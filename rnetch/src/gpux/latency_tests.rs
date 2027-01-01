//! Driver-free tests for early FEC delivery. No sleeps and no external network.
use super::*;

fn fixture() -> (Worker, Arc<SessionState>) {
    let shared = Arc::new(Shared {
        config: GpuxConfig::default(),
        queues: Mutex::new(QueueState {
            sessions: HashMap::new(),
            data: VecDeque::new(),
            retired_flows: BTreeSet::new(),
            revision: 0,
            next_session: 1,
            next_flow: 1,
            flow_count: 0,
        }),
        wake: Condvar::new(),
        stopping: AtomicBool::new(false),
        failure: Mutex::new(None),
    });
    let mut worker = Worker::new(
        UdpSocket::bind("127.0.0.1:0").unwrap(),
        shared,
        42,
        None,
        mpsc::sync_channel(1).0,
        Duration::from_secs(1),
    );
    let session = Arc::new(SessionState::default());
    worker.flows.insert(
        7,
        WorkerFlow {
            target: "192.0.2.1:8888".parse().unwrap(),
            session: Arc::clone(&session),
            last_down_sequence: None,
            opened: true,
        },
    );
    (worker, session)
}

fn data(group: u32, idx: u8, k: u8) -> Packet {
    Packet {
        connection_id: 42,
        packet_type: PacketType::Data,
        packet_seq: u64::from(group) * 10 + u64::from(idx),
        fec_group_id: group,
        fec_k: k,
        fec_n: k + 1,
        fec_index: idx,
        payload: protocol::encode_inner(7, 1, 1, Some(40_000), &[group as u8, idx]).unwrap(),
        ..Packet::default()
    }
}

fn parity(group: u32, k: u8) -> Packet {
    let sources: Vec<_> = (0..k)
        .map(|i| {
            let src = data(group, i, k);
            FecSource {
                fec_index: i,
                packet_seq: src.packet_seq,
                payload: src.payload,
            }
        })
        .collect();
    Packet {
        connection_id: 42,
        packet_type: PacketType::Parity,
        packet_seq: u64::from(group) * 10 + u64::from(k),
        fec_group_id: group,
        fec_k: k,
        fec_n: k + 1,
        fec_index: k,
        payload: protocol::encode_fec(&sources).unwrap(),
        ..Packet::default()
    }
}

fn inject(w: &mut Worker, p: Packet) {
    w.handle_packet(p).unwrap();
    w.flush_received_fec();
}
fn delivered(s: &SessionState) -> Vec<Vec<u8>> {
    lock(&s.received)
        .iter()
        .map(|d| d.payload.clone())
        .collect()
}

#[test]
fn prefix_delivers_before_timer_and_partial_parity_does_not_duplicate() {
    let (mut w, s) = fixture();
    inject(&mut w, data(1, 0, 6));
    assert_eq!(delivered(&s), [[1, 0]]);
    inject(&mut w, parity(1, 1));
    assert_eq!(delivered(&s), [[1, 0]]);
    assert!(w.fec_decode.is_empty());
}

#[test]
fn already_delivered_bytes_remain_available_for_repair() {
    let (mut w, s) = fixture();
    inject(&mut w, data(1, 0, 6));
    inject(&mut w, data(1, 2, 6));
    assert_eq!(delivered(&s), [[1, 0]]);
    inject(&mut w, parity(1, 3));
    inject(&mut w, data(1, 1, 6));
    assert_eq!(delivered(&s), [[1, 0], [1, 1], [1, 2]]);
}
#[test]
fn singleton_parity_then_original_or_reverse_delivers_once() {
    let (mut w, s) = fixture();
    inject(&mut w, parity(1, 1));
    assert_eq!(delivered(&s), [[1, 0]]);
    inject(&mut w, data(1, 0, 1));
    inject(&mut w, data(2, 0, 1));
    assert_eq!(delivered(&s), [[1, 0], [2, 0]]);
    inject(&mut w, parity(2, 1));
    assert_eq!(delivered(&s), [[1, 0], [2, 0]]);
    assert!(w.fec_decode.is_empty());
}

#[test]
fn parity_loss_does_not_hold_next_group_for_half_of_40ms_ttl() {
    let (mut w, s) = fixture();
    inject(&mut w, data(1, 0, 6));
    w.fec_decode.get_mut(&1).unwrap().first_seen = Instant::now() - Duration::from_millis(9);
    inject(&mut w, data(2, 0, 6));
    assert_eq!(delivered(&s), [[1, 0], [2, 0]]);
    inject(&mut w, parity(1, 1));
    assert_eq!(delivered(&s), [[1, 0], [2, 0]]);
}
#[test]
fn genuine_hole_times_out_without_releasing_duplicate_or_stale_data() {
    let (mut w, s) = fixture();
    inject(&mut w, data(1, 0, 6));
    inject(&mut w, data(1, 2, 6));
    w.fec_decode.get_mut(&1).unwrap().first_seen = Instant::now() - Duration::from_millis(9);
    w.flush_received_fec();
    inject(&mut w, parity(1, 3));
    assert_eq!(delivered(&s), [[1, 0], [1, 2]]);
    inject(&mut w, data(2, 1, 6));
    w.fec_decode.get_mut(&2).unwrap().first_seen = Instant::now() - Duration::from_millis(45);
    w.flush_received_fec();
    assert_eq!(delivered(&s), [[1, 0], [1, 2]]);
}

#[test]
fn fresh_control_handshake_wait_is_bounded_while_data_is_queued() {
    let (mut w, _) = fixture();
    w.flows.get_mut(&7).unwrap().opened = false;
    let mut q = lock(&w.shared.queues);
    q.data.push_back(QueuedDatagram {
        flow_id: 7,
        payload: vec![1],
        queued_at: Instant::now(),
        expires: Instant::now() + Duration::from_secs(1),
    });
    assert_eq!(w.next_wait(&q), POLL_INTERVAL);
}
