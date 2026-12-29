//! Emit cross-language fixtures for the aggregator_rsmt_v1 envelope format.
//!
//! Usage:
//!     cargo run --example dump_envelope_fixtures -- <out_dir>
//!
//! Writes `fixtures.json` into `<out_dir>` (directory must already exist).
//! The Go verifier loads this file from
//! `bft-core/core/rootchain/consensus/zkverifier/rsmt/testdata/fixtures.json` to
//! keep both implementations in lockstep.
//!
//! Each fixture captures the inputs to a successful `Verify` call:
//!   - `prev_root`: hex-encoded previous root, or empty string for nil.
//!   - `new_root` : hex-encoded new root (empty string means nil tree).
//!   - `envelope` : hex-encoded `aggregator_rsmt_v1` wire payload.
//!
//! Each case includes the initial batch and the submitted batch in input order,
//! as [key, transaction hash] pairs. The latter can include duplicates.
//! The two reference times distinguish earlier leaves from the new ones.

use rsmt::consistency::{batch_insert_with_proof, encode_aggregator_envelope_v1};
use rsmt::path::SmtKey;
use rsmt::tree::SparseMerkleTree;
use rsmt::{decode_aggregator_envelope_v1, verify_consistency};

/// Reference time every fixture builds its new leaves under.
const REFERENCE_TIME: u64 = 1_755_000_000;
const SEED_REFERENCE_TIME: u64 = REFERENCE_TIME - 1;
type Batch = Vec<(SmtKey, Vec<u8>)>;

/// Insert a declared batch the way a round does: the tree stores values
/// derived from the declared transaction hashes and the reference time, while
/// the envelope keeps declaring the transaction hashes so BFT Core can
/// re-derive them.
fn insert_round(
    tree: &mut SparseMerkleTree,
    batch: &[(SmtKey, Vec<u8>)],
    reference_time: u64,
) -> Vec<u8> {
    let previous = tree.root_hash();
    let derived: Vec<(SmtKey, Vec<u8>)> = batch
        .iter()
        .map(|(k, v)| (*k, rsmt::leaf_value(v, reference_time).to_vec()))
        .collect();
    let (inserted, proof) = batch_insert_with_proof(tree, &derived).unwrap();
    let declared: Batch = inserted
        .iter()
        .map(|(k, _)| {
            let v = batch
                .iter()
                .find(|(bk, _)| bk == k)
                .expect("declared")
                .1
                .clone();
            (*k, v)
        })
        .collect();
    let envelope = encode_aggregator_envelope_v1(&declared, &proof);
    let (decoded, ops) = decode_aggregator_envelope_v1(&envelope).unwrap();
    assert!(verify_consistency(
        &ops,
        previous,
        tree.root_hash(),
        &decoded,
        reference_time
    ));
    envelope
}

fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

fn opt_hex(h: Option<[u8; 32]>) -> String {
    match h {
        Some(x) => hex(&x),
        None => String::new(),
    }
}

fn mk_key(prefix: u8, tag: u8) -> SmtKey {
    let mut k = [0u8; 32];
    k[0] = prefix;
    k[31] = tag;
    k
}

struct Fixture {
    name: &'static str,
    seed_batch: Batch,
    batch: Batch,
    prev_root: String,
    new_root: String,
    envelope: String,
}

fn fixture(name: &'static str, seed_batch: Batch, batch: Batch) -> Fixture {
    let mut tree = SparseMerkleTree::new();
    insert_round(&mut tree, &seed_batch, SEED_REFERENCE_TIME);
    let prev_root = opt_hex(tree.root_hash());
    let envelope = insert_round(&mut tree, &batch, REFERENCE_TIME);
    Fixture {
        name,
        seed_batch,
        batch,
        prev_root,
        new_root: opt_hex(tree.root_hash()),
        envelope: hex(&envelope),
    }
}

fn scenario_empty() -> Fixture {
    // Empty batch against an empty tree: envelope has zero leaves and zero
    // opcodes; prev == new == nil.
    fixture("empty_batch_empty_tree", vec![], vec![])
}

fn scenario_single_leaf() -> Fixture {
    let k = mk_key(0x05, 0x00);
    let v = b"hello".to_vec();
    fixture("single_leaf_into_empty", vec![], vec![(k, v)])
}

fn scenario_two_leaves() -> Fixture {
    // Two keys that diverge immediately: byte 0 = 0x00 vs 0x80 (differ at
    // bit 0, the MSB of byte 0, under RSMT v6a's big-endian bit order).
    let k0 = mk_key(0x00, 0x01);
    let k1 = mk_key(0x80, 0x02);
    fixture(
        "two_leaves_into_empty",
        vec![],
        vec![(k0, b"v0".to_vec()), (k1, b"v1".to_vec())],
    )
}

fn scenario_insert_into_existing() -> Fixture {
    // Build a 3-leaf tree, then insert 2 more leaves in a second batch.
    let seed = vec![
        (mk_key(0x10, 0x01), b"a".to_vec()),
        (mk_key(0x20, 0x02), b"b".to_vec()),
        (mk_key(0x30, 0x03), b"c".to_vec()),
    ];
    let new_batch = vec![
        (mk_key(0x40, 0x04), b"d".to_vec()),
        (mk_key(0x50, 0x05), b"e".to_vec()),
    ];
    fixture("insert_into_existing", seed, new_batch)
}

fn scenario_edge_split_ol() -> Fixture {
    // A single pre-existing leaf, split by a second batch inserting a key
    // that diverges from it partway through — the preserved leaf must be
    // presented opened (O_L), never opaque (S), since it becomes the child
    // of a junction created this round.
    let old = mk_key(0x00, 0x01);
    let new_key = mk_key(0x03, 0x02); // diverges from `old` at bit 6
    fixture(
        "edge_split_emits_ol",
        vec![(old, b"old".to_vec())],
        vec![(new_key, b"new".to_vec())],
    )
}

fn scenario_deep_split_o() -> Fixture {
    // Two pre-existing leaves sharing a 4-bit prefix form one internal
    // NodeBranch. A second batch inserts a key diverging from that shared
    // prefix before the node's own depth, forcing a new junction above it —
    // the preserved NodeBranch must be presented opened (O), never opaque.
    let mut key_a = [0u8; 32];
    key_a[0] = 0b0000_0000; // bits 0..3 = 0000, bit 4 = 0
    let mut key_b = [0u8; 32];
    key_b[0] = 0b0000_1000; // bits 0..3 = 0000, bit 4 = 1
    let mut key_c = [0u8; 32];
    key_c[0] = 0b0010_0000; // bits 0..1 = 00, bit 2 = 1: diverges before depth 4
    fixture(
        "deep_split_emits_o",
        vec![(key_a, b"a".to_vec()), (key_b, b"b".to_vec())],
        vec![(key_c, b"c".to_vec())],
    )
}

fn scenario_large_batch() -> Fixture {
    // Insert 50 leaves into an empty tree to exercise multi-level trees.
    let mut batch = Vec::new();
    for i in 0u8..50 {
        let mut k = [0u8; 32];
        k[0] = i.wrapping_mul(17);
        k[15] = i;
        k[31] = 0xAA;
        batch.push((k, vec![i, i ^ 0x55, i.wrapping_add(1)]));
    }
    fixture("fifty_leaves_into_empty", vec![], batch)
}

fn seeded_shard() -> Fixture {
    // Fixed seed and byte order make these inputs independent of the platform.
    let mut seed = 0x1242_u64;
    let mut bytes = || {
        let mut out = [0; 32];
        for chunk in out.chunks_exact_mut(8) {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
            chunk.copy_from_slice(&seed.to_be_bytes());
        }
        out
    };
    let mut pair = || {
        let mut key = bytes();
        key[0] = 0xa5;
        key[1] |= 0x80; // all keys share a nine-bit shard prefix
        (key, bytes().to_vec())
    };
    let old = (0..16).map(|_| pair()).collect();
    let new = (0..8).map(|_| pair()).collect();
    fixture("seeded_shard", old, new)
}

fn json_batch(batch: &Batch) -> String {
    let pairs: Vec<_> = batch
        .iter()
        .map(|(k, v)| format!("[\"{}\", \"{}\"]", hex(k), hex(v)))
        .collect();
    format!("[{}]", pairs.join(", "))
}

fn fixtures_json() -> String {
    let key = mk_key(0xa5, 0);
    let fixtures = [
        scenario_empty(),
        scenario_single_leaf(),
        scenario_two_leaves(),
        scenario_insert_into_existing(),
        scenario_edge_split_ol(),
        scenario_deep_split_o(),
        scenario_large_batch(),
        fixture(
            "empty_batch_populated_tree",
            vec![(key, vec![1; 32])],
            vec![],
        ),
        fixture(
            "first_transaction_wins",
            vec![],
            vec![(key, vec![1; 32]), (key, vec![2; 32])],
        ),
        fixture(
            "already_present",
            vec![(key, vec![1; 32])],
            vec![(key, vec![2; 32])],
        ),
        fixture(
            "last_bit_split",
            vec![(key, vec![1; 32])],
            vec![(mk_key(0xa5, 1), vec![2; 32])],
        ),
        seeded_shard(),
    ];

    // Hand-rolled JSON to avoid a serde_json dev-dep.
    let mut s = String::new();
    s.push_str("{\n");
    s.push_str(&format!("  \"reference_time\": {},\n", REFERENCE_TIME));
    s.push_str(&format!(
        "  \"seed_reference_time\": {},\n",
        SEED_REFERENCE_TIME
    ));
    s.push_str("  \"fixtures\": [\n");
    for (i, f) in fixtures.iter().enumerate() {
        s.push_str("    {\n");
        s.push_str(&format!("      \"name\": \"{}\",\n", f.name));
        s.push_str(&format!(
            "      \"seed_batch\": {},\n",
            json_batch(&f.seed_batch)
        ));
        s.push_str(&format!("      \"batch\": {},\n", json_batch(&f.batch)));
        s.push_str(&format!("      \"prev_root\": \"{}\",\n", f.prev_root));
        s.push_str(&format!("      \"new_root\": \"{}\",\n", f.new_root));
        s.push_str(&format!("      \"envelope\": \"{}\"\n", f.envelope));
        s.push_str(if i + 1 == fixtures.len() {
            "    }\n"
        } else {
            "    },\n"
        });
    }
    s.push_str("  ]\n}\n");
    s
}

#[test]
fn shared_fixtures_match_both_rounds() {
    assert_eq!(fixtures_json(), include_str!("../testdata/fixtures.json"));
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 2 {
        eprintln!("usage: dump_envelope_fixtures <out_dir>");
        std::process::exit(2);
    }
    let out_dir = std::path::PathBuf::from(&args[1]);
    let out = out_dir.join("fixtures.json");
    std::fs::write(&out, fixtures_json()).expect("write fixtures.json");
    println!("wrote {}", out.display());
}
