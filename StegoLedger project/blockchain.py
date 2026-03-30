from web3 import Web3
from solcx import compile_source, install_solc

# ============================================================
# CONFIG
# ============================================================
GANACHE_URL = "http://127.0.0.1:7545"
SOLC_VERSION = "0.8.0"

# ============================================================
# SMART CONTRACT SOURCE
# ============================================================
CONTRACT_SOURCE = """
pragma solidity ^0.8.0;

contract HashStore {
    string private h;

    function set(string memory _h) public {
        h = _h;
    }

    function get() public view returns (string memory) {
        return h;
    }
}
"""

# ============================================================
# DEPLOY CONTRACT
# ============================================================
def deploy_contract(user_address=None):
    """
    Deploys HashStore contract on Ganache
    Returns: w3, account, contract_address, abi
    """

    # Connect to Ganache
    w3 = Web3(Web3.HTTPProvider(GANACHE_URL))
    if not w3.is_connected():
        raise Exception("❌ Ganache not running")

    # Install compiler
    install_solc(SOLC_VERSION)

    # Compile contract
    compiled = compile_source(CONTRACT_SOURCE, solc_version=SOLC_VERSION)
    iface = compiled["<stdin>:HashStore"]

    # Choose account
    if user_address:
        acct = user_address
    else:
        acct = w3.eth.accounts[0]

    # Deploy
    contract = w3.eth.contract(
        abi=iface["abi"],
        bytecode=iface["bin"]
    )

    tx_hash = contract.constructor().transact({"from": acct})
    receipt = w3.eth.wait_for_transaction_receipt(tx_hash)

    return w3, acct, receipt.contractAddress, iface["abi"]

def load_contract(w3, contract_address):
    """
    Load an already deployed HashStore contract
    (used during decryption for integrity verification)
    """

    install_solc("0.8.0")

    source = """
    pragma solidity ^0.8.0;
    contract HashStore {
        function get() public view returns (string memory) {}
    }
    """

    compiled = compile_source(source, solc_version="0.8.0")
    abi = compiled["<stdin>:HashStore"]["abi"]

    contract = w3.eth.contract(
        address=contract_address,
        abi=abi
    )
    return contract