
import { spawnSync } from "node:child_process";
import { JsonRpcProvider, Wallet, ContractFactory, formatEther } from "ethers";
import { readFileSync } from "node:fs";
import path from "node:path";

const root = path.resolve(import.meta.dirname, "..");
const provider = new JsonRpcProvider("https://sepolia.base.org");

const result = spawnSync(
  path.join(root, ".venv", "Scripts", "python.exe"),
  [path.join(import.meta.dirname, "get-wallet.py")],
  { cwd: root, encoding: "utf8", windowsHide: true }
);

if (result.status !== 0) throw new Error("Wallet retrieval failed.");

const { privateKey } = JSON.parse(result.stdout);
const wallet = new Wallet(privateKey, provider);

const artifact = JSON.parse(
  readFileSync(
    "./artifacts/contracts/NoExiFAuditAnchor.sol/NoExiFAuditAnchor.json",
    "utf8"
  )
);

const network = await provider.getNetwork();
if (network.chainId !== 84532n) throw new Error("Wrong network.");

const factory = new ContractFactory(artifact.abi, artifact.bytecode, wallet);
const transaction = await factory.getDeployTransaction();
const gas = await provider.estimateGas({
  ...transaction,
  from: wallet.address
});

const fees = await provider.getFeeData();
const price = fees.maxFeePerGas ?? fees.gasPrice;

if (!price) throw new Error("Could not obtain gas price.");

const estimatedCost = gas * price;
const balance = await provider.getBalance(wallet.address);

console.log("Network: Base Sepolia");
console.log("Wallet:", wallet.address);
console.log("Balance:", formatEther(balance), "ETH");
console.log("Estimated deployment gas:", gas.toString());
console.log("Estimated deployment cost:", formatEther(estimatedCost), "ETH");
console.log("Balance sufficient:", balance >= estimatedCost);

provider.destroy();
