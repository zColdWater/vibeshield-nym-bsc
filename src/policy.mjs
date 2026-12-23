import { Interface, Transaction, Wallet, getAddress, isAddress, sha256 } from 'ethers';

export const EIP1967_IMPL_SLOT =
  '0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc';

export const BSC_NETWORKS = {
  'bsc-testnet': {
    name: 'BNB Smart Chain Testnet',
    chainId: 97,
    rpcUrl: 'https://bsc-testnet-rpc.publicnode.com',
    fallbackRpcUrls: [
      'https://bsc-testnet-rpc.publicnode.com',
      'https://bsc-testnet-dataseed.bnbchain.org',
      'https://data-seed-prebsc-1-s1.bnbchain.org:8545',
    ],
    explorer: 'https://testnet.bscscan.com',
  },
  'bsc-mainnet': {
    name: 'BNB Smart Chain Mainnet',
    chainId: 56,
    rpcUrl: 'https://bsc-rpc.publicnode.com',
    fallbackRpcUrls: [
      'https://bsc-rpc.publicnode.com',
      'https://bsc-dataseed.bnbchain.org',
    ],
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

const BEP20_IFACE = new Interface([
  'function name() view returns (string)',
  'function symbol() view returns (string)',
  'function decimals() view returns (uint8)',
  'function totalSupply() view returns (uint256)',
  'function allowance(address owner, address spender) view returns (uint256)',
  'function approve(address spender, uint256 value) returns (bool)',
]);

/**
 * Fetches JSON via any standard `fetch`-compatible transport (`mixFetch` or clearnet `fetch`).
 * @param {typeof fetch} fetchImpl
 * @param {string} url
 * @param {{ timeoutMs?: number, headers?: Record<string, string>, method?: string, body?: string }} [opts]
 */
export async function fetchJsonWith(fetchImpl, url, opts = {}) {
  const { timeoutMs = 45_000, retries = 1, headers = {}, method = 'GET', body, signal } = opts;
  let lastErr;
  for (let attempt = 0; attempt <= retries; attempt += 1) {
    try {
      const response = await fetchImpl(url, {
        method,
        headers: { accept: 'application/json', ...headers },
        body,
        signal: signal ?? AbortSignal.timeout(timeoutMs),
      });
      const text = await response.text();
      let json = null;
      try {
        json = JSON.parse(text);
      } catch {
        json = null;
      }
      return { status: response.status, ok: response.ok, text, json };
    } catch (err) {
      lastErr = err;
      if (signal?.aborted) throw err;
    }
  }
  throw lastErr;
}

/**
 * Resolves a CLI/Browser/API scan target from preset name or raw BSC address + domain.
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
  const padded = slotHex.replace(/^0x/, '').padStart(40, '0');
  const candidate = `0x${padded.slice(-40)}`;
  return /^0x0{40}$/i.test(candidate) ? null : getAddress(candidate);
}

/**
 * Extracts critical issue count from ShipBastion quick-score payloads across schema versions.
 * @param {any} payload
 */
export function extractShipBastionCriticalCount(payload) {
  if (!payload || typeof payload !== 'object') return 0;
  if (typeof payload.criticalIssues === 'number') return payload.criticalIssues;
  if (typeof payload.overall?.criticalIssues === 'number') return payload.overall.criticalIssues;
  if (typeof payload.engines?.vibeshield?.critical === 'number') return payload.engines.vibeshield.critical;
  return 0;
}

/**
 * Encodes BEP-20 `approve(address spender, uint256 value)` or `revoke` (`value = 0`) calldata.
 * @param {{ spender: string, amountWei?: bigint | string | number }} opts
 */
export function encodeBep20ApproveCalldata({ spender, amountWei = 0n }) {
  if (!spender || !isAddress(spender)) {
    throw new Error(`Invalid BEP-20 spender address: ${spender}`);
  }
  const checksumSpender = getAddress(spender);
  const amount = BigInt(amountWei);
  const data = BEP20_IFACE.encodeFunctionData('approve', [checksumSpender, amount]);
  return {
    selector: data.slice(0, 10),
    action: amount === 0n ? 'revoke' : 'approve',
    spender: checksumSpender,
    amountWei: amount.toString(),
    data,
  };
}

/**
 * Evaluates combined on-chain BSC contract findings and off-chain dApp security score.
 * @param {{ isContract: boolean, proxyImplementation: string | null, unlimitedAllowance: boolean, domainSecurity: any, simulation?: { ok: boolean, error?: string | null } | null, minDomainScore?: number }} ctx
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
      detail: 'Owner already grants near-unlimited (>= 1e50) BEP-20 allowance to spender; revoke or cap approvals to exact spend.',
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
    if (ctx.domainSecurity.error && score == null) {
      findings.push({
        severity: 'INFO',
        code: 'DOMAIN_INTEL_UNAVAILABLE',
        detail: `Companion domain quick-score lookup returned ${ctx.domainSecurity.error}; proceed with on-chain verification only.`,
      });
    }
  }

  if (ctx.simulation && ctx.simulation.ok === false) {
    findings.push({
      severity: 'MEDIUM',
      code: 'TX_SIMULATION_REVERTED',
      detail: `Pre-sign EVM gas/call simulation reverted over Nym mixnet: ${ctx.simulation.error || 'execution reverted'}`,
    });
    policyScore -= 15;
  }

  policyScore = Math.max(0, Math.min(100, policyScore));
  const hasCriticalOrHigh = findings.some((f) => f.severity === 'CRITICAL' || f.severity === 'HIGH');
  const verdict = hasCriticalOrHigh ? 'BLOCK' : findings.some((f) => f.severity === 'MEDIUM') ? 'WARN' : 'ALLOW';

  return { policyScore, verdict, minDomainScore: minScore, findings };
}

async function readBep20ViaViemOrEthers({ targetAddress, ethersProvider, viemClient, functionName, args = [] }) {
  try {
    if (viemClient) {
      // Dynamic viem path preserved when Node/viem client is passed.
      const { erc20Abi } = await import('viem');
      return await viemClient.readContract({ address: targetAddress, abi: erc20Abi, functionName, args });
    }
    const calldata = BEP20_IFACE.encodeFunctionData(functionName, args);
    const raw = await ethersProvider.call({ to: targetAddress, data: calldata });
    if (!raw || raw === '0x') return null;
    const [decoded] = BEP20_IFACE.decodeFunctionResult(functionName, raw);
    return decoded;
  } catch {
    return null;
  }
}

/**
 * Estimates gas for an EVM call over the supplied provider (typically routed over Nym mixnet).
 * Never throws; returns `{ ok, gasEstimate, error }` so callers can display simulation telemetry.
 */
export async function simulateEvmTx({ ethersProvider, from = null, to, data = '0x', valueWei = 0n }) {
  if (!ethersProvider || typeof ethersProvider.estimateGas !== 'function') {
    return null;
  }
  try {
    const tx = {
      ...(from && isAddress(from) ? { from: getAddress(from) } : {}),
      to: getAddress(to),
      data,
      value: BigInt(valueWei),
    };
    const gas = await ethersProvider.estimateGas(tx);
    return {
      ok: true,
      to: tx.to,
      selector: data.length >= 10 ? data.slice(0, 10) : null,
      gasEstimate: gas.toString(),
      error: null,
    };
  } catch (err) {
    return {
      ok: false,
      to: getAddress(to),
      selector: data.length >= 10 ? data.slice(0, 10) : null,
      gasEstimate: null,
      error: err?.shortMessage || err?.message || String(err),
    };
  }
}

/**
 * Inspects a BSC contract + EIP-1967 proxy slot + BEP-20 metadata/allowance + ShipBastion domain
 * security + optional calldata simulation entirely over injected transports (`mixFetch`, `ethersProvider`).
 */
export async function inspectBscTarget({
  networkKey,
  address,
  domain = null,
  owner = null,
  spender = null,
  fetchImpl,
  ethersProvider,
  viemClient = null,
  minDomainScore = 55,
  simulateCalldata = null,
}) {
  const network = BSC_NETWORKS[networkKey];
  if (!network) throw new Error(`Unsupported BSC network: ${networkKey}`);
  const targetAddress = getAddress(address);

  // Execute sequentially so smolmix SURB streams do not contend on concurrent TLS sessions.
  const blockNumber = await ethersProvider.getBlockNumber();
  const gasPriceWei = viemClient
    ? await viemClient.getGasPrice()
    : ((await ethersProvider.getFeeData())?.gasPrice ?? 1_000_000_000n);
  const codeHex = await ethersProvider.getCode(targetAddress);
  const implSlotHex = await ethersProvider.getStorage(targetAddress, EIP1967_IMPL_SLOT);

  const isContract = Boolean(codeHex && codeHex !== '0x');
  const bytecodeBytes = isContract ? (codeHex.length - 2) / 2 : 0;
  const bytecodeSha256 = isContract ? sha256(codeHex).slice(2) : null;
  const proxyImplementation = isContract ? parseSlotAddress(implSlotHex) : null;

  const token = { detected: false, name: null, symbol: null, decimals: null, totalSupply: null, allowance: null };
  let unlimitedAllowance = false;

  if (isContract) {
    const readOpt = (fn, args = []) =>
      readBep20ViaViemOrEthers({ targetAddress, ethersProvider, viemClient, functionName: fn, args });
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
          unlimitedAllowance = BigInt(allowanceRaw) >= 10n ** 50n;
        }
      }
    }
  }

  let simulation = null;
  if (isContract && simulateCalldata) {
    simulation = await simulateEvmTx({
      ethersProvider,
      from: owner,
      to: targetAddress,
      data: simulateCalldata,
    });
  } else if (isContract && token.detected && owner && spender && isAddress(owner) && isAddress(spender)) {
    const revoke = encodeBep20ApproveCalldata({ spender, amountWei: 0n });
    simulation = await simulateEvmTx({
      ethersProvider,
      from: owner,
      to: targetAddress,
      data: revoke.data,
    });
  }

  let domainSecurity = null;
  if (domain && fetchImpl) {
    const url = `${SHIPBASTION_QUICK_SCORE_URL}?domain=${encodeURIComponent(domain)}`;
    try {
      const res = await fetchJsonWith(fetchImpl, url, { timeoutMs: 30_000 });
      if (res.json && res.json.ok) {
        domainSecurity = {
          status: res.status,
          domain: res.json.domain ?? domain,
          overallScore: res.json.overall?.score ?? null,
          grade: res.json.overall?.grade ?? null,
          criticalIssues: extractShipBastionCriticalCount(res.json),
          elapsedMs: res.json.elapsedMs ?? null,
        };
      } else {
        domainSecurity = { status: res.status, domain, error: `HTTP ${res.status}` };
      }
    } catch (err) {
      domainSecurity = { status: 0, domain, error: err?.message || 'quick-score fetch failed' };
    }
  }

  const policy = evaluateSecurityPolicy({
    isContract,
    proxyImplementation,
    unlimitedAllowance,
    domainSecurity,
    simulation,
    minDomainScore,
  });

  return {
    network: { key: networkKey, name: network.name, chainId: network.chainId, rpcUrl: network.rpcUrl },
    blockNumber: Number(blockNumber),
    gasPriceWei: gasPriceWei.toString(),
    target: {
      address: targetAddress,
      isContract,
      bytecodeBytes,
      bytecodeSha256,
      proxyImplementation,
    },
    token,
    simulation,
    domainSecurity,
    policy,
  };
}

/**
 * Policy-gated offline EIP-155 BSC transaction builder & signer (in-memory ephemeral wallet).
 * Fails closed (`blocked: true`) when `scanResult.policy.verdict === 'BLOCK'` unless explicitly
 * requesting a defensive `revoke` (`approve(spender, 0)`) or setting `overrideBlock: true`.
 */
export async function buildPolicyGatedOfflineBscTx({
  scanResult = null,
  chainId = scanResult?.network?.chainId ?? 97,
  to = scanResult?.target?.address ?? BSC_PRESETS['wbnb-testnet'].address,
  action = 'revoke',
  spender = null,
  amountWei = 0n,
  valueWei = 0n,
  nonce = 0,
  gasPriceWei = scanResult?.gasPriceWei ? BigInt(scanResult.gasPriceWei) : 1_000_000_000n,
  gasLimit = null,
  overrideBlock = false,
} = {}) {
  const normalizedAction = action === 'approve' ? 'approve' : action === 'transfer' ? 'transfer' : 'revoke';
  const verdict = scanResult?.policy?.verdict || 'ALLOW';

  if (verdict === 'BLOCK' && normalizedAction !== 'revoke' && !overrideBlock) {
    return {
      blocked: true,
      action: normalizedAction,
      reason: 'POLICY_BLOCK_REFUSED_SIGNING',
      verdict,
      policyScore: scanResult.policy.policyScore,
      findings: scanResult.policy.findings,
      signatureVerified: false,
    };
  }

  let data = '0x';
  let calldataSelector = null;
  if (spender && isAddress(spender) && (normalizedAction === 'revoke' || normalizedAction === 'approve')) {
    const encoded = encodeBep20ApproveCalldata({
      spender,
      amountWei: normalizedAction === 'revoke' ? 0n : BigInt(amountWei),
    });
    data = encoded.data;
    calldataSelector = encoded.selector;
  }

  const effectiveGasLimit =
    gasLimit != null
      ? BigInt(gasLimit)
      : scanResult?.simulation?.gasEstimate
        ? (BigInt(scanResult.simulation.gasEstimate) * 12n) / 10n
        : data !== '0x'
          ? 65_000n
          : 21_000n;

  const effectiveGasPrice = BigInt(gasPriceWei) > 0n ? BigInt(gasPriceWei) : 1_000_000_000n;
  const ephemeral = Wallet.createRandom();
  const rawSignedTx = await ephemeral.signTransaction({
    type: 0,
    chainId: Number(chainId),
    to: getAddress(to),
    value: BigInt(valueWei),
    data,
    nonce,
    gasLimit: effectiveGasLimit,
    gasPrice: effectiveGasPrice,
  });
  const parsed = Transaction.from(rawSignedTx);

  return {
    blocked: false,
    action: normalizedAction,
    verdictAtSigning: verdict,
    overrideApplied: Boolean(verdict === 'BLOCK' && overrideBlock),
    ephemeralSigner: ephemeral.address,
    chainId: Number(parsed.chainId),
    to: parsed.to,
    calldataSelector,
    calldataHex: data,
    gasLimit: effectiveGasLimit.toString(),
    gasPriceWei: effectiveGasPrice.toString(),
    txHash: parsed.hash,
    rawLengthBytes: (rawSignedTx.length - 2) / 2,
    rawSignedTx,
    signatureVerified: getAddress(parsed.from) === getAddress(ephemeral.address),
  };
}

/**
 * Signs an offline EIP-155 BSC demo transaction using an ephemeral random wallet in memory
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
  const tx = await buildPolicyGatedOfflineBscTx({
    chainId,
    to,
    action: 'transfer',
    valueWei,
    nonce,
    gasPriceWei,
    gasLimit,
  });
  return {
    ephemeralSigner: tx.ephemeralSigner,
    chainId: tx.chainId,
    to: tx.to,
    txHash: tx.txHash,
    rawLengthBytes: tx.rawLengthBytes,
    rawSignedTx: tx.rawSignedTx,
    signatureVerified: tx.signatureVerified,
  };
}
