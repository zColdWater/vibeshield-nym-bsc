import { createHash } from 'node:crypto';
import { Transaction, Wallet } from 'ethers';
import { erc20Abi, getAddress, isAddress } from 'viem';
import { fetchJsonWith } from './nym-transport.mjs';

export const EIP1967_IMPL_SLOT =
  '0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc';

export const BSC_NETWORKS = {
  'bsc-testnet': {
    name: 'BNB Smart Chain Testnet',
    chainId: 97,
    rpcUrl: 'https://bsc-testnet-dataseed.bnbchain.org',
    explorer: 'https://testnet.bscscan.com',
  },
  'bsc-mainnet': {
    name: 'BNB Smart Chain Mainnet',
    chainId: 56,
    rpcUrl: 'https://bsc-dataseed.bnbchain.org',
    explorer: 'https://bscscan.com',
  },
};

export const BSC_PRESETS = {
  usdt: {
    chain: 'bsc-mainnet',
    address: '0x55d398326f99059fF775485246999027B3197955',
    domain: 'https://pancakeswap.finance',
    label: 'BSC-USD (Binance-Peg USDT)',
  },
  wbnb: {
    chain: 'bsc-mainnet',
    address: '0xbb4CdB9CBd36B01bD1cBaEBF2De08d9173bc095c',
    domain: 'https://pancakeswap.finance',
    label: 'Wrapped BNB (WBNB)',
  },
  'pancake-v2': {
    chain: 'bsc-mainnet',
    address: '0x10ED43C718714eb63d5aA57B78B54704E256024E',
    domain: 'https://pancakeswap.finance',
    label: 'PancakeSwap Router v2',
  },
  'wbnb-testnet': {
    chain: 'bsc-testnet',
    address: '0xae13d989daC2f0dEbFf460aC112a837C89BAa7cd',
    domain: 'https://pancakeswap.finance',
    label: 'BSC Testnet WBNB',
  },
  'pancake-testnet': {
    chain: 'bsc-testnet',
    address: '0xD99D1c33F9fC3444f8101754aBC46c52416550D1',
    domain: 'https://pancakeswap.finance',
    label: 'PancakeSwap Testnet Router v2',
  },
};

export const SHIPBASTION_QUICK_SCORE_URL = 'https://api.shipbastion.com/v1/quick-score';

/**
 * Resolves a CLI/API scan target from preset name or raw BSC address + domain.
 * @param {{ chain?: string, target?: string, domain?: string }} input
 */
export function resolveScanTarget(input = {}) {
  const key = String(input.target || 'wbnb-testnet').trim();
  const preset = BSC_PRESETS[key.toLowerCase()];
  if (preset) {
    return {
      networkKey: input.chain || preset.chain,
      address: preset.address,
      domain: input.domain || preset.domain,
      label: preset.label,
    };
  }
  if (!isAddress(key)) {
    throw new Error(
      `Unknown preset or invalid BSC address "${key}". Try a 0x address or one of: ${Object.keys(BSC_PRESETS).join(', ')}`
    );
  }
  return {
    networkKey: input.chain || 'bsc-testnet',
    address: getAddress(key),
    domain: input.domain || null,
    label: key,
  };
}

function parseSlotAddress(slotHex) {
  if (!slotHex || /^0x0+$/.test(slotHex)) return null;
  const candidate = `0x${slotHex.slice(-40)}`;
  return /^0x0{40}$/i.test(candidate) ? null : getAddress(candidate);
}

/**
 * Evaluates combined on-chain BSC contract findings and off-chain dApp security score.
 * @param {{ isContract: boolean, proxyImplementation: string | null, unlimitedAllowance: boolean, domainSecurity: any, minDomainScore?: number }} ctx
 */
export function evaluateSecurityPolicy(ctx) {
  const minScore = ctx.minDomainScore ?? 55;
  const findings = [];
  let policyScore = 90;

  if (!ctx.isContract) {
    findings.push({
      severity: 'HIGH',
      code: 'EOA_TARGET_NO_BYTECODE',
      detail: 'Target address has zero EVM bytecode; interactive dApp deposits to unverified EOAs are blocked.',
    });
    policyScore -= 45;
  }

  if (ctx.proxyImplementation) {
    findings.push({
      severity: 'INFO',
      code: 'EIP1967_UPGRADEABLE_PROXY',
      detail: `Contract delegates execution to implementation ${ctx.proxyImplementation}. Verify timelock/multisig admin before approving funds.`,
    });
    policyScore -= 5;
  }

  if (ctx.unlimitedAllowance) {
    findings.push({
      severity: 'HIGH',
      code: 'UNLIMITED_BEP20_ALLOWANCE',
      detail: 'Owner already grants near-unlimited (>= 1e50) BEP-20 allowance to spender; cap approvals to exact spend.',
    });
    policyScore -= 30;
  }

  if (ctx.domainSecurity) {
    const score = ctx.domainSecurity.overallScore;
    const criticals = ctx.domainSecurity.criticalIssues ?? 0;
    if (criticals > 0) {
      findings.push({
        severity: 'CRITICAL',
        code: 'DOMAIN_CRITICAL_SECURITY_ISSUES',
        detail: `Companion domain reports ${criticals} critical issue(s) via ShipBastion quick-score.`,
      });
      policyScore -= 45;
    }
    if (typeof score === 'number' && score < minScore) {
      findings.push({
        severity: 'MEDIUM',
        code: 'LOW_DOMAIN_SECURITY_SCORE',
        detail: `Companion domain score ${score}/100 (${ctx.domainSecurity.grade ?? 'N/A'}) is below guard threshold ${minScore}/100.`,
      });
      policyScore -= 20;
    }
  }

  policyScore = Math.max(0, Math.min(100, policyScore));
  const hasCriticalOrHigh = findings.some((f) => f.severity === 'CRITICAL' || f.severity === 'HIGH');
  const verdict = hasCriticalOrHigh ? 'BLOCK' : findings.some((f) => f.severity === 'MEDIUM') ? 'WARN' : 'ALLOW';

  return { policyScore, verdict, minDomainScore: minScore, findings };
}

/**
 * Inspects a BSC contract + optional BEP-20 allowance + optional dApp domain entirely
 * over injected transports (`mixFetch`, `ethersProvider`, `viemClient`).
 */
export async function inspectBscTarget({
  networkKey,
  address,
  domain = null,
  owner = null,
  spender = null,
  fetchImpl,
  ethersProvider,
  viemClient,
  minDomainScore = 55,
}) {
  const network = BSC_NETWORKS[networkKey];
  if (!network) throw new Error(`Unsupported BSC network: ${networkKey}`);
  const targetAddress = getAddress(address);

  // Execute sequentially so smolmix SURB streams do not contend on concurrent TLS sessions.
  const blockNumber = await ethersProvider.getBlockNumber();
  const gasPriceWei = await viemClient.getGasPrice();
  const codeHex = await ethersProvider.getCode(targetAddress);
  const implSlotHex = await ethersProvider.getStorage(targetAddress, EIP1967_IMPL_SLOT);

  const isContract = Boolean(codeHex && codeHex !== '0x');
  const bytecodeBytes = isContract ? (codeHex.length - 2) / 2 : 0;
  const bytecodeSha256 = isContract
    ? createHash('sha256').update(codeHex.slice(2), 'hex').digest('hex')
    : null;
  const proxyImplementation = isContract ? parseSlotAddress(implSlotHex) : null;

  const token = { detected: false, name: null, symbol: null, decimals: null, totalSupply: null, allowance: null };
  let unlimitedAllowance = false;

  if (isContract) {
    const readOpt = async (functionName, args = []) => {
      try {
        return await viemClient.readContract({ address: targetAddress, abi: erc20Abi, functionName, args });
      } catch {
        return null;
      }
    };
    const symbol = await readOpt('symbol');
    const decimals = await readOpt('decimals');
    const totalSupply = await readOpt('totalSupply');
    const name = await readOpt('name');
    if (symbol !== null && decimals !== null) {
      token.detected = true;
      token.name = name;
      token.symbol = symbol;
      token.decimals = Number(decimals);
      token.totalSupply = totalSupply !== null ? totalSupply.toString() : null;
      if (owner && spender && isAddress(owner) && isAddress(spender)) {
        const allowanceRaw = await readOpt('allowance', [getAddress(owner), getAddress(spender)]);
        if (allowanceRaw !== null) {
          token.allowance = allowanceRaw.toString();
          unlimitedAllowance = allowanceRaw >= 10n ** 50n;
        }
      }
    }
  }

  let domainSecurity = null;
  if (domain) {
    const url = `${SHIPBASTION_QUICK_SCORE_URL}?url=${encodeURIComponent(domain)}`;
    const res = await fetchJsonWith(fetchImpl, url, { timeoutMs: 30_000 });
    if (res.json && res.json.ok) {
      domainSecurity = {
        status: res.status,
        domain: res.json.domain ?? domain,
        overallScore: res.json.overall?.score ?? null,
        grade: res.json.overall?.grade ?? null,
        criticalIssues: res.json.criticalIssues ?? 0,
        elapsedMs: res.json.elapsedMs ?? null,
      };
    } else {
      domainSecurity = { status: res.status, domain, error: `HTTP ${res.status}` };
    }
  }

  const policy = evaluateSecurityPolicy({
    isContract,
    proxyImplementation,
    unlimitedAllowance,
    domainSecurity,
    minDomainScore,
  });

  return {
    network: { key: networkKey, name: network.name, chainId: network.chainId, rpcUrl: network.rpcUrl },
    blockNumber,
    gasPriceWei: gasPriceWei.toString(),
    target: {
      address: targetAddress,
      isContract,
      bytecodeBytes,
      bytecodeSha256,
      proxyImplementation,
    },
    token,
    domainSecurity,
    policy,
  };
}

/**
 * Signs an offline EIP-155 BSC transaction using an ephemeral random wallet in memory
 * so private keys never touch disk or RPC nodes.
 */
export async function buildOfflineSignedBscDemoTx({
  chainId = 97,
  to = BSC_PRESETS['wbnb-testnet'].address,
  valueWei = 0n,
  nonce = 0,
  gasPriceWei = 1_000_000_000n,
  gasLimit = 21_000n,
} = {}) {
  const ephemeral = Wallet.createRandom();
  const rawSignedTx = await ephemeral.signTransaction({
    type: 0,
    chainId,
    to: getAddress(to),
    value: valueWei,
    nonce,
    gasLimit,
    gasPrice: gasPriceWei,
  });
  const parsed = Transaction.from(rawSignedTx);
  return {
    ephemeralSigner: ephemeral.address,
    chainId: Number(parsed.chainId),
    to: parsed.to,
    txHash: parsed.hash,
    rawLengthBytes: (rawSignedTx.length - 2) / 2,
    signatureVerified: getAddress(parsed.from) === getAddress(ephemeral.address),
  };
}
