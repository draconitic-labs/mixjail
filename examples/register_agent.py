"""Registers an agent identity on BSC testnet with BNB Chain's own Agent SDK.

Nothing here knows about the mixnet. Run it as it is and the RPC provider and
the paymaster both see your address next to the new wallet. Run it in the jail
and they see a mixnet exit:

    mixjail run -- python examples/register_agent.py

The wallet is new each time and needs no test BNB: the MegaFuel paymaster pays.
"""

import secrets

from bnbagent import AgentEndpoint, ERC8004Agent, EVMWalletProvider

wallet = EVMWalletProvider(
    password=secrets.token_hex(16),
    private_key="0x" + secrets.token_hex(32),
    persist=False,
)
print("new wallet:  ", wallet.address)

sdk = ERC8004Agent(wallet_provider=wallet, network="bsc-testnet")
uri = sdk.generate_agent_uri(
    name="mixjail example",
    description="Registered through the Nym mixnet by an unmodified program",
    endpoints=[AgentEndpoint(name="web", endpoint="https://github.com/draconitic-labs/mixjail")],
)
result = sdk.register_agent(agent_uri=uri)
if not result.get("success"):
    raise SystemExit(f"registration failed: {result}")

tx = result["transactionHash"]
receipt = sdk.web3.eth.get_transaction_receipt(tx)
sent = sdk.web3.eth.get_transaction(tx)
print("agent id:    ", result["agentId"])
print("block:       ", receipt["blockNumber"])
print("gas price:   ", sent["gasPrice"], "wei, paid by the wallet")
print("transaction:  https://testnet.bscscan.com/tx/0x" + str(tx).removeprefix("0x"))
