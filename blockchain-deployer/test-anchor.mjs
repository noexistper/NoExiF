
import { spawnSync } from "node:child_process";
import {
  JsonRpcProvider,
  Wallet,
  Contract,
  keccak256,
  toUtf8Bytes,
  ZeroHash
} from "ethers";
import { readFileSync } from "node:fs";
import path from "node:path";

const root = path.resolve(import.meta.dirname, "..");

const result = spawnSync(
  path.join(root, ".venv", "Scripts", "python.exe"),
  [path.join(import.meta.dirname, "get-wallet.py")],
  { cwd: root, encoding: "utf8", windowsHide: true }
);

if (result.status !== 0) throw new Error("Wallet retrieval failed.");

const { privateKey } = JSON.parse(result.stdout);

const deployment = JSON.parse(
  readFileSync("./deployments/base-sepolia.json", "utf8")
);

const artifact = JSON.parse(
  readFileSync(
    "./artifacts/contracts/NoExiFAuditAnchor.sol/NoExiFAuditAnchor.json",
    "utf8"
  )
);

const provider = new JsonRpcProvider("https://sepolia.base.org");
const wallet = new Wallet(privateKey, provider);

const network = await provider.getNetwork();
if (network.chainId !== 84532n) throw new Error("Wrong network.");

const contract = new Contract(
  deployment.address,
  artifact.abi,
  wallet
);

const owner = await contract.owner();

if (owner.toLowerCase() !== wallet.address.toLowerCase()) {
  throw new Error("Wallet is not the contract owner.");
}

// Synthetic test data only. No real case information.
const anchorId = keccak256(toUtf8Bytes("NOEXIF-DISPOSABLE-TEST-001"));
const testDigest = keccak256(
  toUtf8Bytes("NOEXIF-SYNTHETIC-AUDIT-CHECKPOINT-TEST")
);

const existing = await contract.getCheckpointDigest(anchorId);

if (existing !== ZeroHash) {
  throw new Error("Test anchor already exists. Use a new test ID.");
}

console.log("Contract:", deployment.address);
console.log("Owner verified:", owner);
console.log("Submitting synthetic test checkpoint...");

const tx = await contract.anchorCheckpoint(anchorId, testDigest);
console.log("Transaction:", tx.hash);

const receipt = await tx.wait(1);
if (!receipt || receipt.status !== 1) {
  throw new Error("Anchor transaction failed.");
}

const storedDigest = await contract.getCheckpointDigest(anchorId);
const passed = storedDigest.toLowerCase() === testDigest.toLowerCase();

console.log("Stored digest:", storedDigest);
console.log("Original digest:", testDigest);
console.log("Blockchain storage test:", passed ? "PASS" : "FAIL");
console.log("Test transaction:", tx.hash);
console.log("Block:", receipt.blockNumber);

provider.destroy();

if (!passed) process.exitCode = 1;
