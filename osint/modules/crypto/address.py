from __future__ import annotations

from ...core.models import E, Entity, Result, Sev, result
from ...core.registry import module

M = "crypto.address"


async def _btc(ent: Entity, http) -> list[Result]:
    info = await http.get_json(f"https://mempool.space/api/address/{ent.value}")
    if not info:
        return [result(M, "crypto", ent, "Dirección BTC sin datos o no válida", kind="error")]
    cs, ms = info.get("chain_stats", {}), info.get("mempool_stats", {})
    bal = (cs.get("funded_txo_sum", 0) - cs.get("spent_txo_sum", 0)
           + ms.get("funded_txo_sum", 0) - ms.get("spent_txo_sum", 0)) / 1e8
    received = cs.get("funded_txo_sum", 0) / 1e8
    txc = cs.get("tx_count", 0) + ms.get("tx_count", 0)
    src = f"https://mempool.space/address/{ent.value}"
    out = [result(M, "crypto", ent, f"Saldo BTC: {bal:.8f} · recibido total {received:.8f} · {txc} txs",
                  kind="finding", severity=Sev.MED if txc else Sev.INFO, source=src, confidence=95,
                  data={"chain": "bitcoin", "balance_btc": bal, "received_btc": received, "txs": txc})]
    txs = await http.get_json(f"https://mempool.space/api/address/{ent.value}/txs") or []
    others: dict[str, int] = {}
    for tx in txs[:25] if isinstance(txs, list) else []:
        addrs = [(v.get("prevout") or {}).get("scriptpubkey_address") for v in tx.get("vin", [])]
        addrs += [v.get("scriptpubkey_address") for v in tx.get("vout", [])]
        for a in addrs:
            if a and a != ent.value:
                others[a] = others.get(a, 0) + 1
    if txs:
        first = min((t.get("status", {}).get("block_time") or 0) for t in txs if isinstance(t, dict))
        out.append(result(M, "crypto", ent, f"{len(others)} contrapartes en las últimas {len(txs)} txs",
                          data={"contrapartes": dict(sorted(others.items(), key=lambda x: -x[1])[:50]),
                                "bloque_mas_antiguo_visto": first}))
    for a, n in sorted(others.items(), key=lambda x: -x[1])[:8]:
        e = Entity.maybe(E.CRYPTO, a)
        if e:
            out.append(result(M, "crypto", ent, f"Contraparte frecuente ({n} txs): {a}", kind="entity",
                              entity=e, confidence=60))
    return out


async def _eth(ent: Entity, http) -> list[Result]:
    info = await http.get_json(f"https://api.ethplorer.io/getAddressInfo/{ent.value}?apiKey=freekey")
    if not info or "error" in info:
        return [result(M, "crypto", ent, "Dirección ETH sin datos", kind="error")]
    eth = info.get("ETH", {})
    tokens = [f"{(t.get('tokenInfo') or {}).get('symbol')}" for t in info.get("tokens", []) or []]
    src = f"https://etherscan.io/address/{ent.value}"
    out = [result(M, "crypto", ent, f"Saldo ETH: {eth.get('balance', 0):.6f} · {info.get('countTxs', 0)} txs"
                                    f" · {len(tokens)} tokens",
                  kind="finding", severity=Sev.MED if info.get("countTxs") else Sev.INFO, source=src,
                  confidence=90, data={"chain": "ethereum", "balance_eth": eth.get("balance"),
                                       "txs": info.get("countTxs"), "tokens": tokens[:50],
                                       "contrato": bool(info.get("contractInfo"))})]
    if info.get("contractInfo"):
        out.append(result(M, "crypto", ent, "La dirección es un contrato inteligente",
                          data=info.get("contractInfo")))
    hist = await http.get_json(
        f"https://api.ethplorer.io/getAddressTransactions/{ent.value}?apiKey=freekey&limit=25")
    others: dict[str, int] = {}
    for tx in hist if isinstance(hist, list) else []:
        for k in ("from", "to"):
            a = (tx.get(k) or "").lower()
            if a and a != ent.value.lower():
                others[a] = others.get(a, 0) + 1
    for a, n in sorted(others.items(), key=lambda x: -x[1])[:8]:
        e = Entity.maybe(E.CRYPTO, a)
        if e:
            out.append(result(M, "crypto", ent, f"Contraparte frecuente ({n} txs): {a}", kind="entity",
                              entity=e, confidence=60))
    return out


@module("address", "crypto", (E.CRYPTO,), "Saldo, historial y contrapartes (BTC: mempool.space, ETH: Ethplorer)")
async def run(ent: Entity, http, cfg) -> list[Result]:
    if ent.value.lower().startswith("0x"):
        return await _eth(ent, http)
    return await _btc(ent, http)
