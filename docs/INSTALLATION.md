# NoExiF Forensic Knowledge Base — first local version

## What this adds

- Curated JSON reference documents under `knowledge_base/`.
- Dependency-free lexical retrieval at `backend/app/forensic_knowledge.py`.
- Chat integration that retrieves up to five relevant chunks and passes them to the local model.
- `GET /chat/knowledge/search?q=...` to inspect retrieval results.
- Chat responses add `knowledge_base_used` and `sources`; existing clients that read `reply` should continue to work.

This is not a forensic engine, device agent, vector database, or guarantee of accuracy. It does not execute commands or inspect devices.

## Install

1. Stop the FastAPI backend with `Ctrl+C`.
2. Back up your current `backend/app/routers/chat.py` outside the project.
3. Copy the `knowledge_base` folder into the NoExiF project root (merge if it exists).
4. Copy `backend/app/forensic_knowledge.py` into `backend/app/`.
5. Replace `backend/app/routers/chat.py` with the supplied file.
6. No new Python packages are required.
7. Start the backend from the project root, using your normal command. Example:

   ```powershell
   python -m uvicorn backend.app.main:app --host 127.0.0.1 --port 8000 --reload
   ```

**Important:** This update is based on the uploaded `NoExiF(1).zip` snapshot. If your current local `chat.py` contains a newer Qwen response fix, do not overwrite it yet; send me that current file so I can merge retrieval without losing the fix.

## Verify retrieval

```powershell
Invoke-RestMethod 'http://127.0.0.1:8000/chat/knowledge/search?q=USB%20device%20detected%20event%206416'
Invoke-RestMethod 'http://127.0.0.1:8000/chat/knowledge/search?q=What%20does%20Windows%20event%204660%20mean'
Invoke-RestMethod 'http://127.0.0.1:8000/chat/knowledge/search?q=Windows%20event%204664%20hard%20link'
Invoke-RestMethod 'http://127.0.0.1:8000/chat/knowledge/search?q=Audit%20Removable%20Storage%20SACL%204663'
```

Expected facts: 6416 means a new external device was recognised (not proof of transfer); 4660 means an object was deleted; 4664 concerns hard-link creation; 4663 records use of an access right and depends on the required SACL/audit configuration; Audit Removable Storage can log file-system object access on removable storage when configured.

## Test chat

Ask the company chat:

`I suspect an employee copied confidential files to a USB drive. Explain what event 6416, 4663 and Audit Removable Storage can and cannot establish. Separate device detection from proof of file transfer.`

Check that the answer distinguishes device detection from transfer, explains prerequisites, does not claim it inspected a computer, and cites supplied Microsoft references.

## Limits

- The first corpus is small and Windows-focused.
- Lexical retrieval may miss relevant wording or retrieve imperfect matches.
- Knowledge entries require review, versioning, and tests before production use.
- NIST SP 800-86 is from 2006; treat it as foundational guidance, not a substitute for current policy, law, or validated procedures.
- Do not put confidential company evidence in this general reference library.
