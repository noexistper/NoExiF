
import { spawnSync } from "node:child_process";
import {
  JsonRpcProvider,
  Wallet,
  ContractFactory,
  formatEther
} from "ethers";
import { readFileSync, mkdirSync, writeFileSync } from "node:fs";
import path from "node:path";

const root = path.resolve(import.meta.dirname, "..");
const rpc = "https://sepolia.base.org";

console.log("Starting NoExiF contract deployment...");

// Retrieve DPAPI-protected wallet
const result = spawnSync(
  path.join(root, ".venv", "Scripts", "python.exe"),
  [path.join(import.meta.dirname, "get-wallet.py")],
  { cwd: root, encoding: "utf8", windowsHide: true }
);

if (result.status !== 0) {
  throw new Error("Secure wallet retrieval failed.");
}

const { privateKey } = JSON.parse(result.stdout);

const provider = new JsonRpcProvider(rpc);
const wallet = new Wallet(privateKey, provider);

// Verify network
const network = await provider.getNetwork();

if (network.chainId !== 84532n) {
  throw new Error("Wrong network. Deployment cancelled.");
}

// Load compiled contract
const artifactPath = path.join(
  import.meta.dirname,
  "artifacts",
  "contracts",
  "NoExiFAuditAnchor.sol",
  "NoExiFAuditAnchor.json"
);

const artifact = JSON.parse(readFileSync(artifactPath, "utf8"));

const balance = await provider.getBalance(wallet.address);

console.log("Network: Base Sepolia");
console.log("Deployer:", wallet.address);
console.log("Balance:", formatEther(balance), "ETH");

// Deploy
const factory = new ContractFactory(
  artifact.abi,
  artifact.bytecode,
  wallet
);

console.log("Submitting deployment transaction...");

const contract = await factory.deploy();
const tx = contract.deploymentTransaction();

if (!tx) throw new Error("Deployment transaction unavailable.");

console.log("Transaction hash:", tx.hash);

const receipt = await tx.wait(1);

if (!receipt || receipt.status !== 1) {
  throw new Error("Contract deployment failed.");
}

const address = await contract.getAddress();
const deployedCode = await provider.getCode(address);

if (deployedCode === "0x") {
  throw new Error("Contract code verification failed.");
}

// Save public deployment details, never the private key
const deployment = {
  contract: "NoExiFAuditAnchor",
  network: "Base Sepolia",
  chainId: "84532",
  address,
  deployer: wallet.address,
  transactionHash: tx.hash,
  deploymentBlock: receipt.blockNumber,
  gasUsed: receipt.gasUsed.toString(),
  deployedAt: new Date().toISOString()
};

const outputDirectory = path.join(
  import.meta.dirname,
  "deployments"
);

mkdirSync(outputDirectory, { recursive: true });

writeFileSync(
  path.join(outputDirectory, "base-sepolia.json"),
  JSON.stringify(deployment, null, 2),
  { flag: "wx" }
);

console.log("\nNoExiF contract deployed successfully.");
console.log("Contract address:", address);
console.log("Transaction:", tx.hash);
console.log("Block:", receipt.blockNumber);
console.log("Gas used:", receipt.gasUsed.toString());
console.log("Deployment record saved.");

provider.destroy();
