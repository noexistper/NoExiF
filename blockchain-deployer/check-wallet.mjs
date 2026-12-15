
import { spawnSync } from "node:child_process";
import { JsonRpcProvider, Wallet, formatEther } from "ethers";
import path from "node:path";

const root = path.resolve(import.meta.dirname, "..");
const python = path.join(root, ".venv", "Scripts", "python.exe");
const bridge = path.join(import.meta.dirname, "get-wallet.py");

const result = spawnSync(python, [bridge], {
  cwd: root,
  encoding: "utf8",
  windowsHide: true,
  maxBuffer: 1024 * 1024,
});

if (result.status !== 0) {
  throw new Error("Could not retrieve the protected wallet.");
}

const { privateKey } = JSON.parse(result.stdout);

const provider = new JsonRpcProvider("https://sepolia.base.org");
const wallet = new Wallet(privateKey, provider);

const network = await provider.getNetwork();
const balance = await provider.getBalance(wallet.address);

if (network.chainId !== 84532n) {
  throw new Error(`Unexpected network: ${network.chainId}`);
}

console.log("Wallet address:", wallet.address);
console.log("Network: Base Sepolia");
console.log("Chain ID:", network.chainId.toString());
console.log("Test ETH balance:", formatEther(balance));

provider.destroy();
