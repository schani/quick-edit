//! Compares Loro, Automerge and Yrs on workloads that matter for QuickEdit:
//! typing, saving, loading at startup, syncing, merging offline edits, memory,
//! and moving list items (tabs).
//!
//! Usage: cargo run --release -- traces/automerge-paper.json.gz [more traces…]

use std::{
    alloc::{GlobalAlloc, Layout, System},
    hint::black_box,
    io::Read,
    sync::atomic::{AtomicIsize, Ordering},
    time::{Duration, Instant},
};

use serde::Deserialize;

struct Counting;

static LIVE: AtomicIsize = AtomicIsize::new(0);

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        LIVE.fetch_add(layout.size() as isize, Ordering::Relaxed);
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        LIVE.fetch_sub(layout.size() as isize, Ordering::Relaxed);
        unsafe { System.dealloc(ptr, layout) }
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        LIVE.fetch_add(new_size as isize - layout.size() as isize, Ordering::Relaxed);
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static ALLOC: Counting = Counting;

fn live() -> isize {
    LIVE.load(Ordering::Relaxed)
}

#[derive(Deserialize)]
struct RawTrace {
    #[serde(rename = "endContent")]
    end_content: String,
    txns: Vec<RawTxn>,
}

#[derive(Deserialize)]
struct RawTxn {
    patches: Vec<(usize, usize, String)>,
}

/// One edit: delete `del` bytes at byte offset `pos`, then insert `ins` there.
struct Patch {
    pos: usize,
    del: usize,
    ins: String,
}

struct Trace {
    name: String,
    end: String,
    txns: Vec<Vec<Patch>>,
}

fn load_trace(path: &str) -> Trace {
    let mut json = String::new();
    flate2::read::GzDecoder::new(std::fs::File::open(path).expect("open trace"))
        .read_to_string(&mut json)
        .expect("read trace");
    let mut raw: RawTrace = serde_json::from_str(&json).expect("parse trace");
    // QUICK=n keeps only the first n transactions, for fast checks.
    let limit = std::env::var("QUICK").ok().and_then(|n| n.parse().ok());
    if let Some(limit) = limit {
        raw.txns.truncate(limit);
    }
    // Traces count Unicode scalar values; convert to UTF-8 byte offsets.
    let mut doc = String::new();
    let mut ascii = true;
    let txns = raw
        .txns
        .into_iter()
        .map(|txn| {
            txn.patches
                .into_iter()
                .map(|(pos, del, ins)| {
                    let byte = |doc: &str, chars: usize| {
                        if ascii {
                            chars
                        } else {
                            doc.char_indices().nth(chars).map_or(doc.len(), |(i, _)| i)
                        }
                    };
                    let start = byte(&doc, pos);
                    let end = byte(&doc, pos + del);
                    doc.replace_range(start..end, &ins);
                    ascii &= ins.is_ascii();
                    Patch {
                        pos: start,
                        del: end - start,
                        ins,
                    }
                })
                .collect()
        })
        .collect();
    if limit.is_none() {
        assert_eq!(doc, raw.end_content, "trace replay");
    }
    Trace {
        name: path.rsplit('/').next().unwrap().trim_end_matches(".json.gz").into(),
        end: doc,
        txns,
    }
}

/// What each library has to provide for the benchmarks.
trait Crdt: Sized {
    const NAME: &'static str;
    fn new(peer: u64) -> Self;
    fn apply(&mut self, txn: &[Patch]);
    fn text(&self) -> String;
    fn save(&mut self) -> Vec<u8>;
    fn load(bytes: &[u8]) -> Self;
    /// Opaque marker of what a peer has seen, for incremental sync.
    type Version;
    fn version(&mut self) -> Self::Version;
    fn updates_since(&mut self, version: &Self::Version) -> Vec<u8>;
    fn import(&mut self, bytes: &[u8]);
    fn fork(&mut self, peer: u64) -> Self;
    /// Snapshot without history, if the library has one.
    fn save_compact(&mut self) -> Option<Vec<u8>> {
        None
    }
}

mod loro_impl {
    use super::*;
    use loro::{ExportMode, LoroDoc, VersionVector};

    pub struct Loro(pub LoroDoc);

    impl Crdt for Loro {
        const NAME: &'static str = "Loro";
        type Version = VersionVector;

        fn new(peer: u64) -> Self {
            let doc = LoroDoc::new();
            doc.set_peer_id(peer).unwrap();
            Self(doc)
        }
        fn apply(&mut self, txn: &[Patch]) {
            let text = self.0.get_text("text");
            for p in txn {
                if p.del > 0 {
                    text.delete_utf8(p.pos, p.del).unwrap();
                }
                if !p.ins.is_empty() {
                    text.insert_utf8(p.pos, &p.ins).unwrap();
                }
            }
            self.0.commit();
        }
        fn text(&self) -> String {
            self.0.get_text("text").to_string()
        }
        fn save(&mut self) -> Vec<u8> {
            self.0.export(ExportMode::Snapshot).unwrap()
        }
        fn load(bytes: &[u8]) -> Self {
            Self(LoroDoc::from_snapshot(bytes).unwrap())
        }
        fn version(&mut self) -> VersionVector {
            self.0.oplog_vv()
        }
        fn updates_since(&mut self, version: &VersionVector) -> Vec<u8> {
            self.0.export(ExportMode::updates(version)).unwrap()
        }
        fn import(&mut self, bytes: &[u8]) {
            self.0.import(bytes).unwrap();
        }
        fn fork(&mut self, peer: u64) -> Self {
            let doc = self.0.fork();
            doc.set_peer_id(peer).unwrap();
            Self(doc)
        }
        fn save_compact(&mut self) -> Option<Vec<u8>> {
            let frontiers = self.0.oplog_frontiers();
            Some(
                self.0
                    .export(ExportMode::shallow_snapshot(&frontiers))
                    .unwrap(),
            )
        }
    }
}

mod automerge_impl {
    use super::*;
    use automerge::{
        ActorId, AutoCommit, ChangeHash, ObjType, ROOT, ReadDoc, TextEncoding,
        transaction::Transactable,
    };

    pub struct Automerge {
        pub doc: AutoCommit,
        text: automerge::ObjId,
    }

    fn text_id(doc: &AutoCommit) -> automerge::ObjId {
        doc.get(ROOT, "text").unwrap().unwrap().1
    }

    impl Crdt for Automerge {
        const NAME: &'static str = "Automerge";
        type Version = Vec<ChangeHash>;

        fn new(peer: u64) -> Self {
            let mut doc = AutoCommit::new_with_encoding(TextEncoding::Utf8CodeUnit)
                .with_actor(ActorId::from(peer.to_be_bytes().to_vec()));
            let text = doc.put_object(ROOT, "text", ObjType::Text).unwrap();
            doc.commit();
            Self { doc, text }
        }
        fn apply(&mut self, txn: &[Patch]) {
            for p in txn {
                self.doc
                    .splice_text(&self.text, p.pos, p.del as isize, &p.ins)
                    .unwrap();
            }
            self.doc.commit();
        }
        fn text(&self) -> String {
            self.doc.text(&self.text).unwrap()
        }
        fn save(&mut self) -> Vec<u8> {
            self.doc.save()
        }
        fn load(bytes: &[u8]) -> Self {
            let doc = AutoCommit::load(bytes).unwrap();
            let text = text_id(&doc);
            Self { doc, text }
        }
        fn version(&mut self) -> Vec<ChangeHash> {
            self.doc.get_heads()
        }
        fn updates_since(&mut self, version: &Vec<ChangeHash>) -> Vec<u8> {
            self.doc.save_after(version)
        }
        fn import(&mut self, bytes: &[u8]) {
            self.doc.load_incremental(bytes).unwrap();
            self.text = text_id(&self.doc);
        }
        fn fork(&mut self, peer: u64) -> Self {
            let doc = self
                .doc
                .fork()
                .with_actor(ActorId::from(peer.to_be_bytes().to_vec()));
            let text = text_id(&doc);
            Self { doc, text }
        }
    }
}

mod yrs_impl {
    use super::*;
    use yrs::{
        Doc, GetString, OffsetKind, Options, ReadTxn, StateVector, Text, TextRef, Transact,
        Update, updates::decoder::Decode,
    };

    pub struct Yrs {
        pub doc: Doc,
        text: TextRef,
    }

    fn new_doc(peer: u64) -> Doc {
        Doc::with_options(Options {
            client_id: yrs::block::ClientID::new(peer),
            offset_kind: OffsetKind::Bytes,
            ..Options::default()
        })
    }

    impl Crdt for Yrs {
        const NAME: &'static str = "Yrs";
        type Version = StateVector;

        fn new(peer: u64) -> Self {
            let doc = new_doc(peer);
            let text = doc.get_or_insert_text("text");
            Self { doc, text }
        }
        fn apply(&mut self, txn: &[Patch]) {
            let mut t = self.doc.transact_mut();
            for p in txn {
                if p.del > 0 {
                    self.text.remove_range(&mut t, p.pos as u32, p.del as u32);
                }
                if !p.ins.is_empty() {
                    self.text.insert(&mut t, p.pos as u32, &p.ins);
                }
            }
        }
        fn text(&self) -> String {
            self.text.get_string(&self.doc.transact())
        }
        fn save(&mut self) -> Vec<u8> {
            self.doc
                .transact()
                .encode_state_as_update_v2(&StateVector::default())
        }
        fn load(bytes: &[u8]) -> Self {
            let mut this = Self::new(1);
            this.import(bytes);
            this
        }
        fn version(&mut self) -> StateVector {
            self.doc.transact().state_vector()
        }
        fn updates_since(&mut self, version: &StateVector) -> Vec<u8> {
            self.doc.transact().encode_state_as_update_v2(version)
        }
        fn import(&mut self, bytes: &[u8]) {
            self.doc
                .transact_mut()
                .apply_update(Update::decode_v2(bytes).unwrap())
                .unwrap();
        }
        fn fork(&mut self, peer: u64) -> Self {
            let mut other = Self::new(peer);
            let bytes = self.save();
            other.import(&bytes);
            other
        }
    }
}

struct Results {
    rows: Vec<(String, Vec<String>)>,
}

impl Results {
    fn add(&mut self, metric: &str, column: usize, value: String) {
        if let Some(row) = self.rows.iter_mut().find(|(m, _)| m == metric) {
            row.1[column] = value;
        } else {
            let mut values = vec![String::new(); 3];
            values[column] = value;
            self.rows.push((metric.into(), values));
        }
    }
}

fn ms(d: Duration) -> String {
    let ms = d.as_secs_f64() * 1000.;
    if ms < 1. {
        format!("{:.0} µs", ms * 1000.)
    } else {
        format!("{ms:.1} ms")
    }
}

fn kb(bytes: usize) -> String {
    if bytes < 10_000 {
        format!("{bytes} B")
    } else {
        format!("{:.0} KB", bytes as f64 / 1024.)
    }
}

/// Fastest of `runs` timings.
fn best<T>(runs: usize, mut f: impl FnMut() -> T) -> (Duration, T) {
    let mut best = Duration::MAX;
    let mut out = None;
    for _ in 0..runs {
        let start = Instant::now();
        let value = black_box(f());
        best = best.min(start.elapsed());
        out = Some(value);
    }
    (best, out.unwrap())
}

fn run<C: Crdt>(trace: &Trace, col: usize, results: &mut Results) {
    eprintln!("{}…", C::NAME);
    let build = |txns: &[Vec<Patch>]| {
        let mut doc = C::new(1);
        for txn in txns {
            doc.apply(txn);
        }
        doc
    };

    // Typing: one transaction per keystroke batch in the trace.
    let (time, doc) = best(3, || build(&trace.txns));
    assert_eq!(doc.text(), trace.end, "{} final text", C::NAME);
    results.add("Replay trace (type every edit)", col, ms(time));

    // Memory held by the document once built.
    drop(doc);
    let before = live();
    let mut doc = build(&trace.txns);
    results.add(
        "Memory of the document",
        col,
        kb((live() - before).max(0) as usize),
    );

    // Save and load (startup) with full history.
    let (time, snapshot) = best(1, || doc.save());
    results.add("Save snapshot", col, ms(time));
    results.add("Snapshot size (full history)", col, kb(snapshot.len()));
    let (time, text) = best(5, || C::load(&snapshot).text());
    assert_eq!(text, trace.end);
    results.add("Load snapshot + get text", col, ms(time));

    // Snapshot without history.
    match doc.save_compact() {
        Some(compact) => {
            results.add("Snapshot size (no history)", col, kb(compact.len()));
            let (time, text) = best(5, || C::load(&compact).text());
            assert_eq!(text, trace.end);
            results.add("Load no-history snapshot + get text", col, ms(time));
        }
        None => {
            results.add("Snapshot size (no history)", col, "n/a".into());
            results.add("Load no-history snapshot + get text", col, "n/a".into());
        }
    }

    // A small note, like most tabs: the first 2% of the trace.
    let small = build(&trace.txns[..trace.txns.len() / 50]).save();
    let (time, _) = best(50, || C::load(&small).text());
    results.add("Load small note (2% of trace)", col, ms(time));

    // Live sync: every 50 transactions, ship the delta to a second replica.
    let (time, bytes) = best(2, || {
        let mut a = C::new(1);
        let mut b = a.fork(2);
        let mut sent = 0;
        let mut version = a.version();
        for chunk in trace.txns.chunks(50) {
            for txn in chunk {
                a.apply(txn);
            }
            let delta = a.updates_since(&version);
            version = a.version();
            sent += delta.len();
            b.import(&delta);
        }
        assert_eq!(b.text(), trace.end, "{} live sync", C::NAME);
        sent
    });
    results.add("Live sync, 50-edit batches (total)", col, ms(time));
    results.add("Live sync bytes sent", col, kb(bytes));

    // Offline merge: two replicas diverge, then exchange everything.
    let half = trace.txns.len() / 2;
    let mut a = build(&trace.txns[..half]);
    let mut b = a.fork(2);
    let fork_point = a.version();
    for txn in &trace.txns[half..] {
        a.apply(txn);
    }
    for i in 0..2000 {
        b.apply(&[Patch {
            pos: 0,
            del: 0,
            ins: format!("offline line {i}\n"),
        }]);
    }
    let from_a = a.updates_since(&fork_point);
    let from_b = b.updates_since(&fork_point);
    let (time, _) = best(1, || {
        a.import(&from_b);
        b.import(&from_a);
    });
    assert_eq!(a.text(), b.text(), "{} converged", C::NAME);
    results.add("Merge after offline divergence", col, ms(time));
}

fn moves() {
    use automerge::{ObjType, ROOT, ReadDoc, transaction::Transactable};
    const ITEMS: usize = 100;
    const MOVES: usize = 10_000;
    let mut rng = 0x2545F4914F6CDD1Du64;
    let mut next = move || {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        rng
    };
    let plan: Vec<(usize, usize)> = (0..MOVES)
        .map(|_| ((next() % ITEMS as u64) as usize, (next() % ITEMS as u64) as usize))
        .collect();

    println!("\n## Moving list items (tabs): {ITEMS} items, {MOVES} moves\n");
    println!("| | Native move | Time | Snapshot | Concurrent move of one item |");
    println!("|---|---|---|---|---|");

    // Loro: movable list.
    {
        let setup = || {
            let doc = loro::LoroDoc::new();
            doc.set_peer_id(1).unwrap();
            let list = doc.get_movable_list("tabs");
            for i in 0..ITEMS {
                list.push(i as i64).unwrap();
            }
            doc.commit();
            doc
        };
        let (time, doc) = best(3, || {
            let doc = setup();
            let list = doc.get_movable_list("tabs");
            for &(from, to) in &plan {
                list.mov(from, to).unwrap();
                doc.commit();
            }
            doc
        });
        let size = doc.export(loro::ExportMode::Snapshot).unwrap().len();
        let a = setup();
        let b = a.fork();
        b.set_peer_id(2).unwrap();
        a.get_movable_list("tabs").mov(0, ITEMS - 1).unwrap();
        a.commit();
        b.get_movable_list("tabs").mov(0, ITEMS / 2).unwrap();
        b.commit();
        a.import(&b.export(loro::ExportMode::Snapshot).unwrap()).unwrap();
        let len = a.get_movable_list("tabs").len();
        println!(
            "| Loro | yes | {} | {} | {} items afterwards{} |",
            ms(time),
            kb(size),
            len,
            if len == ITEMS { " ✓" } else { " (duplicated)" }
        );
    }

    // Automerge: delete + insert.
    {
        let setup = || {
            let mut doc = automerge::AutoCommit::new();
            let list = doc.put_object(ROOT, "tabs", ObjType::List).unwrap();
            for i in 0..ITEMS {
                doc.insert(&list, i, i as i64).unwrap();
            }
            doc.commit();
            (doc, list)
        };
        let move_item = |doc: &mut automerge::AutoCommit, list: &automerge::ObjId, from, to| {
            let value = match doc.get(list, from).unwrap().unwrap().0 {
                automerge::Value::Scalar(s) => s.into_owned(),
                _ => unreachable!(),
            };
            doc.delete(list, from).unwrap();
            doc.insert(list, to, value).unwrap();
            doc.commit();
        };
        let (time, mut doc) = best(3, || {
            let (mut doc, list) = setup();
            for &(from, to) in &plan {
                move_item(&mut doc, &list, from, to);
            }
            doc
        });
        let size = doc.save().len();
        let (mut a, list) = setup();
        let mut b = a.fork().with_actor(automerge::ActorId::from(vec![2]));
        move_item(&mut a, &list, 0, ITEMS - 1);
        move_item(&mut b, &list, 0, ITEMS / 2);
        a.merge(&mut b).unwrap();
        let len = a.length(&list);
        println!(
            "| Automerge | no (delete + insert) | {} | {} | {} items afterwards{} |",
            ms(time),
            kb(size),
            len,
            if len == ITEMS { " ✓" } else { " (duplicated)" }
        );
    }

    // Yrs: delete + insert.
    {
        use yrs::{Array, ArrayRef, Doc, Options, ReadTxn, StateVector, Transact, Update, updates::decoder::Decode};
        let setup = |client_id| {
            let doc = Doc::with_options(Options {
                client_id,
                ..Options::default()
            });
            let list = doc.get_or_insert_array("tabs");
            {
                let mut t = doc.transact_mut();
                for i in 0..ITEMS {
                    list.push_back(&mut t, i as i64);
                }
            }
            (doc, list)
        };
        let move_item = |doc: &Doc, list: &ArrayRef, from: usize, to: usize| {
            let mut t = doc.transact_mut();
            let value = list.get(&t, from as u32).unwrap();
            list.remove(&mut t, from as u32);
            let value: i64 = value.cast().unwrap();
            list.insert(&mut t, to as u32, value);
        };
        let (time, (doc, _)) = best(3, || {
            let (doc, list) = setup(yrs::block::ClientID::new(1));
            for &(from, to) in &plan {
                move_item(&doc, &list, from, to);
            }
            (doc, list)
        });
        let size = doc
            .transact()
            .encode_state_as_update_v2(&StateVector::default())
            .len();
        let (a, list_a) = setup(yrs::block::ClientID::new(1));
        let b = Doc::with_options(Options {
            client_id: yrs::block::ClientID::new(2),
            ..Options::default()
        });
        let list_b = b.get_or_insert_array("tabs");
        let initial = a.transact().encode_state_as_update_v2(&StateVector::default());
        b.transact_mut()
            .apply_update(Update::decode_v2(&initial).unwrap())
            .unwrap();
        move_item(&a, &list_a, 0, ITEMS - 1);
        move_item(&b, &list_b, 0, ITEMS / 2);
        let from_b = b.transact().encode_state_as_update_v2(&StateVector::default());
        a.transact_mut()
            .apply_update(Update::decode_v2(&from_b).unwrap())
            .unwrap();
        let len = list_a.len(&a.transact()) as usize;
        println!(
            "| Yrs | no (delete + insert) | {} | {} | {} items afterwards{} |",
            ms(time),
            kb(size),
            len,
            if len == ITEMS { " ✓" } else { " (duplicated)" }
        );
    }
}

fn main() {
    let paths: Vec<String> = std::env::args().skip(1).collect();
    for path in &paths {
        let trace = load_trace(path);
        let patches: usize = trace.txns.iter().map(Vec::len).sum();
        println!(
            "\n## {} ({} transactions, {} edits, {} KB final)\n",
            trace.name,
            trace.txns.len(),
            patches,
            trace.end.len() / 1024
        );
        let mut results = Results { rows: Vec::new() };
        run::<loro_impl::Loro>(&trace, 0, &mut results);
        run::<automerge_impl::Automerge>(&trace, 1, &mut results);
        run::<yrs_impl::Yrs>(&trace, 2, &mut results);
        println!("| | Loro | Automerge | Yrs |");
        println!("|---|---|---|---|");
        for (metric, values) in results.rows {
            println!("| {metric} | {} |", values.join(" | "));
        }
    }
    moves();
}
