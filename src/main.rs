use crossterm::{
    event::{self, Event, KeyCode},
    execute,
    terminal::{disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen},
};
use etherparse::{NetSlice, SlicedPacket, TransportSlice};
use pcap::{Active, Capture, Device};
use ratatui::{
    backend::CrosstermBackend,
    layout::{Constraint, Direction, Layout},
    style::{Color, Modifier, Style},
    widgets::{Block, Borders, Paragraph, Row, Table, TableState},
    Terminal,
};
use std::{
    io::{self, Stdout},
    net::Ipv4Addr,
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver, Sender},
        Arc,
    },
    thread,
    time::Duration,
};

#[derive(Clone, Debug)]
struct PacketInfo {
    id: usize,
    ip_version: String,
    transport_proto: String,
    src: String,
    src_port: String,
    dst: String,
    dst_port: String,
    len: usize,
    payload_preview: String,
}

fn init_pcap() -> Capture<Active> {
    let used_device = Device::lookup()
        .expect("Could not search for devices")
        .expect("No default device found");

    Capture::from_device(used_device)
        .expect("Device error")
        .open()
        .expect("Could not open device")
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let (tx, rx): (Sender<PacketInfo>, Receiver<PacketInfo>) = mpsc::channel();

    let is_capturing = Arc::new(AtomicBool::new(true));
    let capture_flag = Arc::clone(&is_capturing);

    thread::spawn(move || {
        let mut cap = init_pcap();
        let mut count = 0;

        while let Ok(packet) = cap.next_packet() {
            if !capture_flag.load(Ordering::Relaxed) {
                thread::sleep(Duration::from_millis(100));
                continue;
            }

            if let Ok(sliced_packet) = SlicedPacket::from_ethernet(&packet.data) {
                if let Some(net) = sliced_packet.net {
                    let (ip_version, src_ip, dst_ip) = match &net {
                        NetSlice::Ipv4(s) => (
                            "IPv4".to_string(),
                            s.header().source_addr().to_string(),
                            s.header().destination_addr().to_string(),
                        ),
                        NetSlice::Ipv6(s) => (
                            "IPv6".to_string(),
                            s.header().source_addr().to_string(),
                            s.header().destination_addr().to_string(),
                        ),
                        NetSlice::Arp(s) => {
                            let src_bytes = s.sender_protocol_addr();
                            let dst_bytes = s.target_protocol_addr();

                            let src = if let Ok(bytes) = <[u8; 4]>::try_from(src_bytes) {
                                Ipv4Addr::from(bytes).to_string()
                            } else {
                                format!("{:?}", src_bytes)
                            };

                            let dst = if let Ok(bytes) = <[u8; 4]>::try_from(dst_bytes) {
                                Ipv4Addr::from(bytes).to_string()
                            } else {
                                format!("{:?}", dst_bytes)
                            };

                            ("ARP".to_string(), src, dst)
                        }
                    };

                    let mut transport_proto = "Other".to_string();
                    let mut src_port = "-".to_string();
                    let mut dst_port = "-".to_string();

                    if let Some(transport) = &sliced_packet.transport {
                        match transport {
                            TransportSlice::Tcp(s) => {
                                transport_proto = "TCP".to_string();
                                src_port = s.source_port().to_string();
                                dst_port = s.destination_port().to_string();
                            }
                            TransportSlice::Udp(s) => {
                                transport_proto = "UDP".to_string();
                                src_port = s.source_port().to_string();
                                dst_port = s.destination_port().to_string();
                            }
                            TransportSlice::Icmpv4(_) => transport_proto = "ICMPv4".to_string(),
                            TransportSlice::Icmpv6(_) => transport_proto = "ICMPv6".to_string(),
                        }
                    }

                    let payload_bytes: &[u8] = match &sliced_packet.transport {
                        Some(TransportSlice::Tcp(s)) => s.payload(),
                        Some(TransportSlice::Udp(s)) => s.payload(),
                        Some(TransportSlice::Icmpv4(s)) => s.payload(),
                        Some(TransportSlice::Icmpv6(s)) => s.payload(),
                        _ => net.ip_payload_ref().map(|p| p.payload).unwrap_or(&[]),
                    };

                    let payload_preview = if !payload_bytes.is_empty() {
                        payload_bytes
                            .iter()
                            .take(25)
                            .map(|&b| if b.is_ascii_graphic() || b == b' ' { b as char } else { '.' })
                            .collect::<String>()
                    } else {
                        "<empty>".to_string()
                    };

                    let info = PacketInfo {
                        id: count,
                        ip_version,
                        transport_proto,
                        src: src_ip,
                        src_port,
                        dst: dst_ip,
                        dst_port,
                        len: packet.data.len(),
                        payload_preview,
                    };

                    count += 1;
                    if tx.send(info).is_err() {
                        break;
                    }
                }
            }
        }
    });

    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

    let res = run_app(&mut terminal, rx, is_capturing);

    disable_raw_mode()?;
    execute!(terminal.backend_mut(), LeaveAlternateScreen)?;
    terminal.show_cursor()?;

    if let Err(err) = res {
        println!("Error: {:?}", err);
    }

    Ok(())
}

fn run_app(
    terminal: &mut Terminal<CrosstermBackend<Stdout>>,
    rx: Receiver<PacketInfo>,
    is_capturing: Arc<AtomicBool>,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut packets: Vec<PacketInfo> = Vec::new();
    let mut table_state = TableState::default();
    let mut last_action_msg = String::from("Ready.");

    loop {
        while let Ok(packet) = rx.try_recv() {
            packets.push(packet);
            if packets.len() > 1000 {
                packets.remove(0);
            }
        }

        terminal.draw(|f| {
            let chunks = Layout::default()
                .direction(Direction::Vertical)
                .margin(1)
                .constraints([Constraint::Min(3), Constraint::Length(3)].as_ref())
                .split(f.area());

            let rows: Vec<Row> = packets
                .iter()
                .map(|p| {
                    Row::new(vec![
                        p.id.to_string(),
                        p.ip_version.clone(),
                        p.transport_proto.clone(),
                        format!("{}:{}", p.src, p.src_port),
                        format!("{}:{}", p.dst, p.dst_port),
                        format!("{} B", p.len),
                        p.payload_preview.clone(),
                    ])
                })
                .collect();

            let state_str = if is_capturing.load(Ordering::Relaxed) {
                "RUNNING"
            } else {
                "PAUSED"
            };

            let table = Table::new(
                rows,
                [
                    Constraint::Percentage(5),
                    Constraint::Percentage(8),
                    Constraint::Percentage(8),
                    Constraint::Percentage(25),
                    Constraint::Percentage(25),
                    Constraint::Percentage(9),
                    Constraint::Percentage(20),
                ],
            )
            .header(
                Row::new(vec!["ID", "IP", "Proto", "Source", "Destination", "Length", "Payload"])
                    .style(Style::default().add_modifier(Modifier::BOLD)),
            )
            .row_highlight_style(
                Style::default()
                    .bg(Color::Blue)
                    .fg(Color::White)
                    .add_modifier(Modifier::BOLD),
            )
            .highlight_symbol(">> ")
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .title(format!(" Rust Sniffer [{}] - Packets ({}) ", state_str, packets.len())),
            );

            f.render_stateful_widget(table, chunks[0], &mut table_state);

            let help_text = Paragraph::new(format!(
                " [q]: Quit | [Space]: Start/Pause | [↑/↓/j/k]: Navigate | Status: {}",
                last_action_msg
            ))
            .style(Style::default().fg(Color::Yellow))
            .block(Block::default().borders(Borders::ALL));

            f.render_widget(help_text, chunks[1]);
        })?;

        if event::poll(Duration::from_millis(20))? {
            if let Event::Key(key) = event::read()? {
                match key.code {
                    KeyCode::Char('q') => return Ok(()),

                    KeyCode::Char(' ') => {
                        let current = is_capturing.load(Ordering::Relaxed);
                        is_capturing.store(!current, Ordering::Relaxed);
                        last_action_msg = if !current {
                            "Capturing resumed.".to_string()
                        } else {
                            "Capturing paused.".to_string()
                        };
                    }

                    KeyCode::Up | KeyCode::Char('k') => {
                        let i = match table_state.selected() {
                            Some(i) => {
                                if i == 0 {
                                    packets.len().saturating_sub(1)
                                } else {
                                    i - 1
                                }
                            }
                            None => 0,
                        };
                        table_state.select(Some(i));
                    }

                    KeyCode::Down | KeyCode::Char('j') => {
                        let i = match table_state.selected() {
                            Some(i) => {
                                if i + 1 >= packets.len() {
                                    0
                                } else {
                                    i + 1
                                }
                            }
                            None => 0,
                        };
                        table_state.select(Some(i));
                    }

                    _ => {}
                }
            }
        }
    }
}