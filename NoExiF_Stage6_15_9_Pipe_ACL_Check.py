import subprocess
import time
import pywintypes
import win32file
import win32pipe
import win32security

PIPE = r"\\.\pipe\NoExiF.PrivilegedForensics.v1"

def connect():
    deadline = time.monotonic() + 10
    last_error = None
    while time.monotonic() < deadline:
        try:
            win32pipe.WaitNamedPipe(PIPE, 500)
            handle = win32file.CreateFile(
                PIPE,
                win32file.GENERIC_READ | win32file.GENERIC_WRITE,
                0, None, win32file.OPEN_EXISTING, 0, None
            )
            return handle
        except pywintypes.error as exc:
            last_error = exc
            time.sleep(0.15)
    raise RuntimeError(f"Could not open named pipe: {last_error}")

def main():
    handle = connect()
    try:
        descriptor = win32security.GetSecurityInfo(
            handle,
            win32security.SE_FILE_OBJECT,
            win32security.DACL_SECURITY_INFORMATION
        )
        dacl = descriptor.GetSecurityDescriptorDacl()
        if dacl is None:
            print("FAIL: Pipe has no DACL (NULL DACL).")
            raise SystemExit(1)

        print("Named-pipe DACL entries:")
        entries = []
        for index in range(dacl.GetAceCount()):
            ace = dacl.GetAce(index)
            ace_type = ace[0][0]
            access_mask = ace[1]
            sid = ace[2]
            sid_text = win32security.ConvertSidToStringSid(sid)
            try:
                account, domain, account_type = win32security.LookupAccountSid(None, sid)
                identity = f"{domain}\\{account}" if domain else account
            except Exception:
                identity = "unresolved"
            entry = (ace_type, access_mask, sid_text, identity)
            entries.append(entry)
            print(
                f"ACE {index}: type={ace_type} "
                f"access_mask=0x{access_mask:08X} "
                f"sid={sid_text} identity={identity}"
            )

        expected_sids = {
            "SYSTEM": "S-1-5-18",
            "Administrators": "S-1-5-32-544",
            "Configured noexi client": "S-1-5-21-4009417041-4055495366-2931234804-1001",
        }
        print("\nExpected principals:")
        found_sids = {item[2] for item in entries}
        all_found = True
        for label, sid in expected_sids.items():
            found = sid in found_sids
            all_found = all_found and found
            print(f"{label}: {'PRESENT' if found else 'MISSING'} ({sid})")

        print("\nService status:")
        result = subprocess.run(
            ["sc.exe", "query", "NoExiFPrivilegedForensics"],
            capture_output=True, text=True, check=False
        )
        print(result.stdout.strip())
        running = "STATE" in result.stdout and "RUNNING" in result.stdout

        print(
            f"\nSUMMARY: dacl_present={dacl is not None}; "
            f"expected_principals_present={all_found}; service_running={running}"
        )
        if not all_found or not running:
            raise SystemExit(1)
    finally:
        win32file.CloseHandle(handle)

if __name__ == "__main__":
    main()
