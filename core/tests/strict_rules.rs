//! The rules of `consensus::strict`, and that what the wallet itself builds (a TMSG message from each address type) passes them.

use std::collections::{BTreeSet, HashSet};
use std::path::Path;

use tencoin_core::consensus::address::Network;
use tencoin_core::consensus::block::{Block, BlockHeader};
use tencoin_core::consensus::merkle::merkle_root;
use tencoin_core::consensus::strict::STRICT_RULES_ACTIVATION_HEIGHT;
use tencoin_core::consensus::spend::Spent;
use tencoin_core::consensus::tx::{Condition, Transaction, TxIn, TxOut};
use tencoin_core::consensus::validation::{validate_block_with_pow, Coin, CoinView, HeaderInfo, HeaderView, ParentInfo, Rejection};
use tencoin_core::mempool::pool::Mempool;
use tencoin_core::wallet::hd_db::{prev_out_from_coin, UtxoSource};
use tencoin_core::wallet::locks::PrevOut;
use tencoin_core::wallet::tcb::Tcb;
use tencoin_core::wallet::tcm::Tcm;
use tencoin_core::wallet::tmsg_inbox::{prepare_message, submit_message, MempoolView, PrepareArgs};

const NOW: i64 = 1_798_400_000;
const HEIGHT: i64 = 18_000;

struct Fake(Vec<([u8; 32], Coin)>);

impl CoinView for Fake {
    fn coin(&self, txid: &[u8; 32], vout: u32) -> Option<Coin> {
        self.0.iter().find(|(id, _)| id == txid && vout == 0).map(|(_, c)| c.clone())
    }
}

impl UtxoSource for Fake {
    fn unspent_by_scripts(&self, scripts: &HashSet<Vec<u8>>) -> Vec<(PrevOut, bool)> {
        self.0.iter().filter(|(_, c)| scripts.contains(&c.spent.script_pubkey)).map(|(id, c)| (prev_out_from_coin(*id, 0, c), true)).collect()
    }
    fn is_script_active(&self, _script: &[u8]) -> bool {
        false
    }
    fn tip_context(&self) -> (i64, i64) {
        (HEIGHT, NOW)
    }
}

struct Pool<'a>(Mempool, &'a Fake);

impl MempoolView for Pool<'_> {
    fn spent_inputs(&self) -> BTreeSet<(String, u32)> {
        BTreeSet::new()
    }
    fn transaction(&self, _txid: &str) -> Option<Transaction> {
        None
    }
    fn add_transaction(&mut self, tx: &Transaction, _utxo_set: &dyn UtxoSource, _height: i64, _block_time: i64) -> (bool, String) {
        match self.0.add_transaction(tx, Some(self.1), HEIGHT, Some(NOW as u64), NOW) {
            Ok(()) => (true, String::new()),
            Err(e) => (false, e),
        }
    }
}

fn coin(script: Vec<u8>, value: u64) -> Coin {
    Coin { spent: Spent { script_pubkey: script, value, condition: Condition::None }, height: 100, is_coinbase: false }
}

#[test]
fn a_message_sent_from_each_address_type_is_accepted_by_the_mempool() {
    use tencoin_core::wallet::{hd_wallet, manager, payload, privkey};
    let net = Network::MAINNET;
    let dir = std::env::temp_dir().join(format!("tencoin-strict-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    manager::create_wallet(&dir, "t", "password-123", &net).unwrap();
    let w = manager::open_wallet(&dir, "t", "password-123").unwrap();
    let tcb = Tcb::open(Path::new(w["_tcb_path"].as_str().unwrap())).unwrap();
    let tcm = Tcm::open(Path::new(w["_tcm_path"].as_str().unwrap())).unwrap();
    let pj = payload::from_serde(&w);
    let keys = privkey::signing_secret(&pj).unwrap();
    let new_address = |addr_type: &str, index: i64| {
        let (address, script) = hd_wallet::peek_address(&tcb, addr_type, 0, index, &net).unwrap();
        tcb.add_address(addr_type, 0, index, &address, &payload::to_hex(&script), "", false).unwrap();
        (address, script)
    };
    let (recipient, _) = new_address("p2pkh", 1);
    let row = tcb.get_address_row(&recipient).unwrap().unwrap().to_addr_row().unwrap();
    let secret = keys.private_key_for(&row).unwrap();
    let recipient_key = tencoin_core::wallet::ec::privkey_to_pubkey(secret.as_ref(), true).unwrap();

    for (n, addr_type) in ["p2pkh", "p2wpkh"].into_iter().enumerate() {
        let (from, script) = new_address(addr_type, 2);
        let coins = Fake(vec![([n as u8 + 1; 32], coin(script, 100_000_000))]);
        let mut pool = Pool(Mempool::new(), &coins);
        let args = PrepareArgs { from_address: &from, to_address: &recipient, recipient_pubkey: &recipient_key, text: "salam", amount: 1000, height: HEIGHT, block_time: NOW };
        let encrypt = |plain: &[u8], key: &[u8]| tencoin_core::wallet::tmsg_crypto::encrypt_message(plain, key, None);
        let prepared = prepare_message(&tcb, Some(&tcm), &keys, &coins, Some(&pool), &args, &encrypt).unwrap_or_else(|e| panic!("{addr_type}: {}", e.message));
        submit_message(&prepared, &tcb, &tcm, &mut pool, &coins, None, HEIGHT, NOW, None).unwrap_or_else(|e| panic!("{addr_type}: {}", e.message));
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_transaction_without_inputs_or_outputs_stays_out_of_the_mempool() {
    let empty = Transaction { version: 1, vin: Vec::new(), vout: Vec::new(), locktime: 0, has_witness: false };
    assert!(Mempool::new().add_transaction(&empty, None, HEIGHT, None, NOW).is_err());
}

struct NoHeaders;

impl HeaderView for NoHeaders {
    fn header_at(&self, _height: u64) -> Option<HeaderInfo> {
        None
    }
}

#[test]
fn a_block_may_not_recreate_an_unspent_output() {
    let coinbase = Transaction {
        version: 1,
        vin: vec![TxIn { prev_txid: [0; 32], vout: u32::MAX, script_sig: vec![1, 1], sequence: u32::MAX, witness: Vec::new() }],
        vout: vec![TxOut { value: 1000, script_pubkey: [vec![0, 20], vec![7; 20]].concat(), condition: Condition::None }],
        locktime: 0,
        has_witness: false,
    };
    let txid = coinbase.txid();
    let parent = ParentInfo { hash: [9; 32], timestamp: 1000, bits: 0x1c00_ffff };
    let header = BlockHeader { version: 1, prev_block_hash: parent.hash, merkle_root: merkle_root(&[txid]), timestamp: 2000, bits: parent.bits, nonce: 0 };
    let block = Block { header, transactions: vec![coinbase] };
    let check = |coins: &Fake| validate_block_with_pow(&block, coins, &NoHeaders, STRICT_RULES_ACTIVATION_HEIGHT, Some(&parent), &|_, _| true);
    assert!(check(&Fake(Vec::new())).is_ok(), "{:?}", check(&Fake(Vec::new())));
    let existing = Fake(vec![(txid, coin(vec![0x51], 5))]);
    assert!(matches!(check(&existing), Err(Rejection::DuplicateTransaction)));
}
