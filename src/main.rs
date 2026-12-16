#![forbid(unsafe_code)]
use clap::Parser;
use serde::{
    Serialize,
    Deserialize
};
use std::{
    collections::{
        BTreeMap,
        BTreeSet
    },
    fs,
    io::{
        self,
        Read,
        Write,
        IsTerminal
    },
    net::{
        IpAddr,
        Ipv4Addr,
        Ipv6Addr,
        SocketAddr,
        TcpListener
    },
    path::{
        Path,
        PathBuf
    },
    time::{
        Duration,
        Instant
    }
};
use ipnet::IpNet;

// Command-line configuration
#[derive(Parser, Debug)]
#[command(version, about = "Read-only Linux network observability")]
struct Args {
    #[arg(long, default_value = "/proc")]
    proc: PathBuf,
    #[arg(long, conflicts_with = "ipv6")]
    ipv4: bool,
    #[arg(long)]
    ipv6: bool,
    #[arg(long, value_parser = ["TCP", "UDP"], ignore_case = true)]
    protocol: Option<String>,
    #[arg(long)]
    port: Option<u16>,
    #[arg(long)]
    local_ip: Option<IpNet>,
    #[arg(long)]
    remote_ip: Option<IpNet>,
    #[arg(long)]
    state: Vec<String>,
    #[arg(long)]
    listen: bool,
    #[arg(long)]
    established: bool,
    #[arg(long)]
    timewait: bool,
    #[arg(long)]
    closewait: bool,
    #[arg(long)]
    finwait: bool,
    #[arg(long)]
    processes: bool,
    #[arg(long)]
    namespaces: bool,
    #[arg(long)]
    stats: bool,
    #[arg(long)]
    details: bool,
    #[arg(long)]
    count: bool,
    #[arg(long)]
    observatory: bool,
    #[arg(long)]
    no_color: bool,
    #[arg(long, default_value_t = 30)]
    limit: usize,
    #[arg(long, default_value_t = 50000)]
    max_connections: usize,
    #[arg(long, default_value_t = 10485760)]
    max_bytes: usize,
    #[arg(long, default_value_t = 4096)]
    max_fds: usize,
    #[arg(long, default_value_t = 4096)]
    namespace_limit: usize,
    #[arg(long, default_value_t = 3)]
    scan_seconds: u64,
    #[arg(long, num_args = 0..=1, default_missing_value = "2", value_parser = clap::value_parser!(u64).range(1..))]
    watch: Option<u64>,
    #[arg(long)]
    frames: Option<usize>,
    #[arg(long)]
    destination: Option<IpAddr>,
    #[arg(long, conflicts_with_all = ["csv", "prometheus"])]
    json: bool,
    #[arg(long, conflicts_with = "prometheus")]
    csv: bool,
    #[arg(long)]
    prometheus: bool,
    #[arg(long)]
    prometheus_export: Option<u16>,
    #[arg(long, default_value = "127.0.0.1")]
    prometheus_host: IpAddr,
    #[arg(long)]
    output: Option<PathBuf>,
    #[arg(long)]
    baseline: Option<PathBuf>,
}

// Data models
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Owner {
    pid: u32,
    name: String,
    start_ticks: u64
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Connection {
    family: u8,
    protocol: String,
    local_ip: IpAddr,
    local_port: u16,
    remote_ip: IpAddr,
    remote_port: u16,
    state: String,
    tx_queue: u64,
    rx_queue: u64,
    timer: u64,
    timer_ticks: u64,
    retransmits: u64,
    uid: u64,
    inode: u64,
    owners: Vec<Owner>
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Route {
    family: u8,
    interface: String,
    destination: IpNet,
    gateway: IpAddr,
    metric: u64,
    flags: u64,
    source: Option<IpNet>
}

type Counters = BTreeMap<String, i128>;

#[derive(Default, Serialize, Deserialize)]
struct Snapshot {
    version: String,
    timestamp: String,
    namespace: Option<String>,
    duration: f64,
    connections: Vec<Connection>,
    routes: Vec<Route>,
    interfaces: BTreeMap<String,
    Counters>,
    counters: Counters,
    sources: BTreeMap<String,
    String>,
    issues: Vec<String>,
    complete: bool,
    namespaces: BTreeMap<String,
    Vec<u32>>,
    extra: BTreeMap<String,
    Vec<String>>,
    candidates: Vec<Route>,
    rates: BTreeMap<String,
    BTreeMap<String,
    f64>>,
    changes: BTreeMap<String,
    usize>,
    drift: BTreeMap<String,
    Vec<String>>
}

// Parsing helpers
fn clean(s: &str) -> String {
    s.chars().map(|c| if c.is_control() {
        '?'
    } else {
        c
    }).collect()
}

fn hex(s: &str) -> Option<u64> {
    u64::from_str_radix(s, 16).ok()
}

fn address(s: &str, native: bool) -> Option<IpAddr> {
    if !s.is_ascii() || !matches!(s.len(), 8|32) {
        return None;
    }
    let mut bytes = (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i+2], 16).ok()).collect::<Option<Vec<_>>>()?;
    if native && cfg!(target_endian = "little") {
        for chunk in bytes.chunks_exact_mut(4) {
            chunk.reverse();
        }
    }
    if bytes.len() == 4 {
        Some(Ipv4Addr::from(<[u8; 4]>::try_from(bytes).ok()?).into())
    } else {
        Some(Ipv6Addr::from(<[u8; 16]>::try_from(bytes).ok()?).into())
    }
}

fn endpoint(s: &str) -> Option<(IpAddr, u16)> {
    let (a, p) = s.split_once(':')?;
    Some((address(a, true)?, u16::from_str_radix(p, 16).ok()?))
}

fn pair(s: &str) -> Option<(u64, u64)> {
    let (a, b) = s.split_once(':')?;
    Some((hex(a)?, hex(b)?))
}

// Socket and route parsing
fn socket(line: &str, family: u8, protocol: &str) -> Option<Connection> {
    let f: Vec<_> = line.split_whitespace().collect();
    if f.len()<10 {
        return None;
    }
    let (local_ip, local_port) = endpoint(f[1])?;
    let (remote_ip, remote_port) = endpoint(f[2])?;
    let code = hex(f[3])?;
    let states = ["UNKNOWN", "ESTABLISHED", "SYN_SENT", "SYN_RECV", "FIN_WAIT1", "FIN_WAIT2", "TIME_WAIT", "CLOSE", "CLOSE_WAIT", "LAST_ACK", "LISTEN", "CLOSING", "NEW_SYN_RECV"];
    let state = if protocol == "UDP" && code == 7 {
        "UNCONNECTED".into()
    } else {
        states.get(code as usize).map(|s|s.to_string()).unwrap_or_else(|| format!("UNKNOWN-{code:02X}"))
    };
    let (tx_queue, rx_queue) = pair(f[4])?;
    let (timer, timer_ticks) = pair(f[5])?;
    Some(Connection {
        family,
        protocol: protocol.into(),
        local_ip,
        local_port,
        remote_ip,
        remote_port,
        state,
        tx_queue,
        rx_queue,
        timer,
        timer_ticks,
        retransmits: hex(f[6])?,
        uid: f[7].parse().ok()?,
        inode: f[9].parse().ok()?,
        owners: vec![]
    })
}

fn route(line: &str, v6: bool) -> Option<Route> {
    let f: Vec<_> = line.split_whitespace().collect();
    if v6 {
        if f.len()<10 {
            return None;
        }
        Some(Route {
            family: 6,
            interface: clean(f[9]),
            destination: IpNet::new(address(f[0], false)?, hex(f[1])?.try_into().ok()?).ok()?.trunc(),
            gateway: address(f[4], false)?,
            metric: hex(f[5])?,
            flags: hex(f[8])?,
            source: Some(IpNet::new(address(f[2], false)?, hex(f[3])?.try_into().ok()?).ok()?.trunc())
        })
    }
    else {
        if f.len()<8 {
            return None;
        }
        let IpAddr::V4(mask) = address(f[7], true)? else {
            return None;
        };
        let m = u32::from(mask);
        let prefix = m.leading_ones();
        if m.count_ones() != prefix {
            return None;
        }
        Some(Route {
            family: 4,
            interface: clean(f[0]),
            destination: IpNet::new(address(f[1], true)?, prefix as u8).ok()?.trunc(),
            gateway: address(f[2], true)?,
            metric: f[6].parse().ok()?,
            flags: hex(f[3])?,
            source: None
        })
    }
}

// Bounded source collection
impl Snapshot {
    fn issue(&mut self, source: &str, message: impl std::fmt::Display) {
        self.sources.insert(source.into(), "incomplete".into());
        if self.issues.len()<100 {
            self.issues.push(clean(&format!("{source}: {message}")));
        }
    }
    fn lines(&mut self, a: &Args, name: &str) -> Vec<String> {
        self.sources.insert(name.into(), "complete".into());
        let result = ( || -> io::Result<String> {
            let mut b = Vec::new();
            fs::File::open(a.proc.join(name))?.take(a.max_bytes.saturating_add(1) as u64).read_to_end(&mut b)?;
            if b.len()>a.max_bytes {
                return Err(io::Error::other("byte budget exceeded"));
            }
            String::from_utf8(b).map_err(io::Error::other)
        })();
        match result {
            Ok(s) => s.lines().map(str::to_owned).collect(),
            Err(e) => {
                self.issue(name, e);
                vec![]
            }
        }
    }
}

// Process and namespace discovery
fn start_ticks(path: &Path) -> Option<u64> {
    fs::read_to_string(path.join("stat")).ok()?.rsplit_once(')')?.1.split_whitespace().nth(19)?.parse().ok()
}

fn scan(s: &mut Snapshot, a: &Args) {
    let deadline = Instant::now()+Duration::from_secs(a.scan_seconds);
    let targets: BTreeSet<_> = s.connections.iter().map(|c|c.inode).filter(|i|*i != 0).collect();
    let mut owners: BTreeMap<u64,
    Vec<Owner>>=BTreeMap::new();
    let source = if a.processes {
        "owners"
    } else {
        "namespaces"
    };
    s.sources.insert(source.into(), "complete".into());
    if a.namespaces {
        s.sources.insert("namespaces".into(), "complete".into());
    }
    let entries = match fs::read_dir(&a.proc) {
        Ok(e) => e,
        Err(e) => {
            s.issue(source, e);
            return;
        }
    };
    let mut scanned = 0;
    for entry in entries.flatten() {
        let Ok(pid) = entry.file_name().to_string_lossy().parse::<u32>() else {
            continue;
        };
        if Instant::now()>=deadline || scanned>=a.namespace_limit {
            s.issue(source, "scan budget exceeded");
            if a.namespaces {
                s.issue("namespaces", "scan budget exceeded");
            }
            break;
        }
        scanned += 1;
        let path = entry.path();
        if a.namespaces {
            match fs::read_link(path.join("ns/net")) {
                Ok(n) => s.namespaces.entry(n.to_string_lossy().into_owned()).or_default().push(pid),
                Err(e) if e.kind() == io::ErrorKind::PermissionDenied => s.issue("namespaces", e),
                Err(_) => {
                }
            }
        }
        if !a.processes {
            continue;
        }
        let Some(before) = start_ticks(&path) else {
            continue;
        };
        let name = clean(fs::read_to_string(path.join("comm")).unwrap_or_default().trim());
        let mut found = BTreeSet::new();
        match fs::read_dir(path.join("fd")) {
            Ok(fds) => {
                for (i, fd) in fds.flatten().enumerate() {
                    if i>=a.max_fds || Instant::now()>=deadline {
                        s.issue("owners", "descriptor budget exceeded");
                        break;
                    }
                    if let Ok(link) = fs::read_link(fd.path()) {
                        if let Some(inode) = link.to_string_lossy().strip_prefix("socket:[").and_then(|v|v.strip_suffix(']')).and_then(|v|v.parse::<u64>().ok()) {
                            if targets.contains(&inode) {
                                found.insert(inode);
                            }
                        }
                    }
                }
            },
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => s.issue("owners", e),
            Err(_) => {
            }
        }
        if start_ticks(&path) == Some(before) {
            for inode in found {
                owners.entry(inode).or_default().push(Owner {
                    pid,
                    name: name.clone(),
                    start_ticks: before
                });
            }
        }
    }
    for c in &mut s.connections {
        c.owners = owners.get(&c.inode).cloned().unwrap_or_default();
    }
}

// Network snapshot collection
fn collect(a: &Args) -> Snapshot {
    let start = Instant::now();
    let mut s = Snapshot {
        version: env!("CARGO_PKG_VERSION").into(),
        timestamp: chrono::Utc::now().to_rfc3339(),
        namespace: fs::read_link(a.proc.join("self/ns/net")).ok().map(|p|p.to_string_lossy().into_owned()),
        ..Default::default()
    };
    for protocol in ["TCP", "UDP"] {
        if a.protocol.as_ref().is_some_and(|p|!p.eq_ignore_ascii_case(protocol)) {
            continue;
        }
        for family in [4, 6] {
            if (a.ipv4 && family == 6) ||(a.ipv6 && family == 4) {
                continue;
            }
            let name = format!("net/{}{}", protocol.to_lowercase(), if family == 6 {
                "6"
            } else {
                ""
            });
            for line in s.lines(a, &name).iter().skip(1) {
                if s.connections.len()>=a.max_connections {
                    s.issue(&name, "socket budget exceeded");
                    break;
                }
                match socket(line, family, protocol) {
                    Some(c) => s.connections.push(c),
                    None => s.issue(&name, "invalid socket row")
                }
            }
        }
    }
    if a.processes || a.namespaces {
        scan(&mut s, a);
    }
    let mut states = a.state.clone();
    for (enabled, state) in [(a.listen, "LISTEN"), (a.established, "ESTABLISHED"), (a.timewait, "TIME_WAIT"), (a.closewait, "CLOSE_WAIT"), (a.finwait, "FIN_WAIT1"), (a.finwait, "FIN_WAIT2")] {
        if enabled {
            states.push(state.into());
        }
    }
    s.connections.retain(|c|a.port.is_none_or(|p|p == c.local_port || p == c.remote_port) && a.local_ip.is_none_or(|n|n.contains(&c.local_ip)) && a.remote_ip.is_none_or(|n|n.contains(&c.remote_ip)) &&(states.is_empty() || states.iter().any(|v|v.eq_ignore_ascii_case(&c.state))));
    for (name, v6) in [("net/route", false), ("net/ipv6_route", true)] {
        for line in s.lines(a, name).iter().skip(if v6 {
            0
        } else {
            1
        }) {
            match route(line, v6) {
                Some(r) => s.routes.push(r),
                None => s.issue(name, "invalid route row")
            }
        }
    }
    let keys = ["rx_bytes", "rx_packets", "rx_errors", "rx_drops", "rx_fifo", "rx_frame", "rx_compressed", "rx_multicast", "tx_bytes", "tx_packets", "tx_errors", "tx_drops", "tx_fifo", "tx_collisions", "tx_carrier", "tx_compressed"];
    for line in s.lines(a, "net/dev").iter().skip(2) {
        if let Some((name, data)) = line.rsplit_once(':') {
            let values = data.split_whitespace().map(str::parse::<i128>).collect::<Result<Vec<_>,
            _>>();
            if let Ok(v) = values {
                if v.len() == 16 {
                    s.interfaces.insert(clean(name.trim()), keys.iter().map(|k|k.to_string()).zip(v).collect());
                    continue;
                }
            }
        }
        s.issue("net/dev", "invalid interface row");
    }
    for name in ["net/snmp", "net/netstat"] {
        for pair in s.lines(a, name).chunks(2) {
            if pair.len() != 2 {
                s.issue(name, "missing counter values");
                continue;
            }
            let k: Vec<_> = pair[0].split_whitespace().collect();
            let v: Vec<_> = pair[1].split_whitespace().collect();
            if k.is_empty() || k.len() != v.len() || k[0] != v[0] {
                s.issue(name, "counter header mismatch");
                continue;
            }
            for (key, value) in k.iter().zip(v.iter()).skip(1) {
                match value.parse() {
                    Ok(n) => {
                        s.counters.insert(format!("{}.{}", k[0].trim_end_matches(':'), key), n);
                    },
                    Err(_) => s.issue(name, "invalid counter")
                }
            }
        }
    }
    for name in ["net/snmp6", "net/sockstat", "net/sockstat6"] {
        for line in s.lines(a, name) {
            let f: Vec<_> = line.split_whitespace().collect();
            let (prefix, fields) = if name == "net/snmp6" {
                (String::new(), f.as_slice())
            } else if !f.is_empty() {
                (format!("{}.", f[0].trim_end_matches(':')), &f[1..])
            } else {
                continue;
            };
            for p in fields.chunks(2) {
                if p.len() == 2 {
                    if let Ok(n) = p[1].parse() {
                        s.counters.insert(format!("{prefix}{}", p[0]), n);
                        continue;
                    }
                }
                s.issue(name, "invalid counter pair");
            }
        }
    }
    if a.details || a.observatory {
        for name in ["net/arp", "net/if_inet6", "net/unix"] {
            let rows = s.lines(a, name);
            s.extra.insert(name.into(), rows);
        }
    }
    if let Some(ip) = a.destination {
        s.candidates = s.routes.iter().filter(|r|r.flags&1 != 0 && r.flags&0x200 == 0 && r.destination.contains(&ip)).cloned().collect();
        s.candidates.sort_by_key(|r|(std::cmp::Reverse(r.destination.prefix_len()), r.metric));
    }
    s.complete = s.sources.values().all(|v|v == "complete");
    s.duration = start.elapsed().as_secs_f64();
    s
}

// Inventory and historical comparison
fn inventory(s: &Snapshot) -> BTreeSet<String> {
    s.connections.iter().filter(|c|c.state == "LISTEN" ||(c.protocol == "UDP" && c.remote_port == 0)).map(|c|format!("{} {}:{}", c.protocol, c.local_ip, c.local_port)).chain(s.routes.iter().map(|r|format!("{} {} via {} metric {} flags {} source {:?}", r.interface, r.destination, r.gateway, r.metric, r.flags, r.source))).collect()
}

// Socket and route parsing
fn socket_complete(s: &Snapshot) -> bool {
    s.sources.iter().filter(|(k, _)|k.starts_with("net/tcp") || k.starts_with("net/udp")).all(|(_, v)|v == "complete")
}

fn history(s: &mut Snapshot, old: &Snapshot, elapsed: f64) {
    if socket_complete(s) && socket_complete(old) {
        let identity = |c: &Connection|format!("{} {}:{} {}:{} {}", c.protocol, c.local_ip, c.local_port, c.remote_ip, c.remote_port, c.inode);
        let before: BTreeMap<_,
        _>=old.connections.iter().map(|c|(identity(c), &c.state)).collect();
        let after: BTreeMap<_,
        _>=s.connections.iter().map(|c|(identity(c), &c.state)).collect();
        s.changes.insert("added".into(), after.keys().filter(|k|!before.contains_key(*k)).count());
        s.changes.insert("removed".into(), before.keys().filter(|k|!after.contains_key(*k)).count());
        s.changes.insert("transitions".into(), after.iter().filter(|(k, v)|before.get(*k).is_some_and(|o|o != *v)).count());
    }
    if elapsed>0.0 && s.sources.get("net/dev").is_some_and(|v|v == "complete") && old.sources.get("net/dev").is_some_and(|v|v == "complete") {
        for (name, counters) in &s.interfaces {
            if let Some(previous) = old.interfaces.get(name) {
                let rates = counters.iter().filter_map(|(k, v)|previous.get(k).filter(|p|v>=*p).map(|p|(k.clone(), (*v-*p) as f64/elapsed))).collect();
                s.rates.insert(name.clone(), rates);
            }
        }
    }
}

// Output and metrics
fn states(s: &Snapshot) -> BTreeMap<String, usize> {
    let mut counts = BTreeMap::new();
    for c in &s.connections {
        *counts.entry(c.state.clone()).or_default() += 1;
    }
    counts
}

fn metrics(s: &Snapshot) -> String {
    let mut out = format!("# TYPE rust_routes_collection_complete gauge\nrust_routes_collection_complete {}\n", u8::from(s.complete));
    for (name, status) in &s.sources {
        out += &format!("rust_routes_source_complete{{source=\"{name}\"}} {}\n", u8::from(status == "complete"));
    }
    if socket_complete(s) {
        out += &format!("rust_routes_sockets {}\n", s.connections.len());
        for (state, count) in states(s) {
            out += &format!("rust_routes_socket_state{{state=\"{state}\"}} {count}\n");
        }
    }
    out
}

fn render(s: &Snapshot, a: &Args) -> Result<String, Box<dyn std::error::Error>> {
    if a.json {
        return Ok(serde_json::to_string_pretty(s)?);
    }
    if a.prometheus {
        return Ok(metrics(s));
    }
    if a.csv {
        let mut w = csv::Writer::from_writer(Vec::new());
        w.write_record(["family", "protocol", "local_ip", "local_port", "remote_ip", "remote_port", "state", "tx_queue", "rx_queue", "timer", "timer_ticks", "retransmits", "uid", "inode", "owners"])?;
        for c in &s.connections {
            w.write_record([c.family.to_string(), c.protocol.clone(), c.local_ip.to_string(), c.local_port.to_string(), c.remote_ip.to_string(), c.remote_port.to_string(), c.state.clone(), c.tx_queue.to_string(), c.rx_queue.to_string(), c.timer.to_string(), c.timer_ticks.to_string(), c.retransmits.to_string(), c.uid.to_string(), c.inode.to_string(), serde_json::to_string(&c.owners)?])?;
        }
        return Ok(String::from_utf8(w.into_inner()?)?);
    }
    let color = io::stdout().is_terminal() && !a.no_color && a.output.is_none();
    let heading = |name: &str|format!("\n{}{}{}\n{}\n", if color {
        "\x1b[1;38;5;147m"
    } else {
        ""
    }, name, if color {
        "\x1b[0m"
    } else {
        ""
    }, "─".repeat(78));
    let mut out = heading(if a.observatory {
        "RUST ROUTES / OBSERVATORY"
    } else {
        "RUST ROUTES"
    });
    out += &format!("{} | {:.2} ms | {}\nSockets {}   Routes {}   Interfaces {}\n", s.namespace.as_deref().unwrap_or("unknown namespace"), s.duration*1000.0, if s.complete {
        "COMPLETE"
    } else {
        "INCOMPLETE"
    }, s.connections.len(), s.routes.len(), s.interfaces.len());
    let counts = states(s);
    let max = counts.values().copied().max().unwrap_or(1);
    for (state, n) in counts {
        out += &format!("{state:16} {:24} {n:6}\n", "━".repeat((24*n/max).max(1)));
    }
    if !a.count {
        out += &heading("SOCKETS");
        let mut sockets: Vec<_> = s.connections.iter().collect();
        sockets.sort_by_key(|c|(c.protocol.clone(), c.local_port, c.local_ip));
        for c in sockets.into_iter().take(a.limit) {
            out += &format!("{}{} {:15} {} → {}  q={}/{}\n", c.protocol, c.family, c.state, SocketAddr::new(c.local_ip, c.local_port), SocketAddr::new(c.remote_ip, c.remote_port), c.rx_queue, c.tx_queue);
            for o in &c.owners {
                out += &format!("    {} PID {}\n", o.name, o.pid);
            }
        }
        if s.connections.len()>a.limit {
            out += &format!("{} additional sockets omitted\n", s.connections.len()-a.limit);
        }
        out += &heading("ROUTING TABLES");
        for r in s.routes.iter().take(a.limit) {
            out += &format!("{:12} {} via {} metric {}\n", r.interface, r.destination, r.gateway, r.metric);
        }
        out += &heading("INTERFACES");
        for (name, c) in &s.interfaces {
            out += &format!("{name:12} RX {:14} B  TX {:14} B\n", c["rx_bytes"], c["tx_bytes"]);
            if let Some(r) = s.rates.get(name) {
                out += &format!("    RX {:.2} KiB/s   TX {:.2} KiB/s\n", r.get("rx_bytes").unwrap_or(&0.0)/1024.0, r.get("tx_bytes").unwrap_or(&0.0)/1024.0);
            }
        }
        if a.stats {
            out += &heading("KERNEL COUNTERS");
            for (k, v) in &s.counters {
                out += &format!("{k:42} {v:16}\n");
            }
        }
    }
    if a.destination.is_some() {
        out += &heading("ROUTE CANDIDATES (not policy routing)");
        for r in &s.candidates {
            out += &format!("{} via {} dev {} metric {}\n", r.destination, r.gateway, r.interface, r.metric);
        }
    }
    if a.namespaces {
        out += &heading("NETWORK NAMESPACES");
        for (n, pids) in &s.namespaces {
            out += &format!("{}: {} processes\n", clean(n), pids.len());
        }
    }
    for (name, rows) in &s.extra {
        out += &heading(name);
        for row in rows.iter().take(a.limit) {
            out += &format!("{}\n", clean(row));
        }
    }
    if !s.changes.is_empty() {
        out += &format!("Changes: {:?}\n", s.changes);
    }
    for (kind, rows) in &s.drift {
        out += &heading(kind);
        for row in rows {
            out += &format!("{}\n", clean(row));
        }
    }
    for issue in &s.issues {
        out += &format!("WARNING: {issue}\n");
    }
    Ok(out)
}

// Execution and export loop
fn run(a: Args) -> Result<i32, Box<dyn std::error::Error>> {
    if let Some(port) = a.prometheus_export {
        let server = TcpListener::bind(SocketAddr::new(a.prometheus_host, port))?;
        for stream in server.incoming() {
            let mut stream = stream?;
            stream.set_read_timeout(Some(Duration::from_secs(5)))?;
            stream.set_write_timeout(Some(Duration::from_secs(5)))?;
            let mut buf = [0; 4096];
            let Ok(n) = stream.read(&mut buf) else {
                continue;
            };
            let ok = String::from_utf8_lossy(&buf[..n]).starts_with("GET /metrics ");
            let body = if ok {
                metrics(&collect(&a))
            } else {
                "Not found\n".into()
            };
            let _ = write!(stream, "HTTP/1.1 {}\r\nContent-Type: text/plain; version=0.0.4\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", if ok {
                "200 OK"
            } else {
                "404 Not Found"
            }, body.len(), body);
        }
        return Ok(0);
    }
    let baseline: Option<Snapshot>=if let Some(path) = &a.baseline {
        if a.ipv4 || a.ipv6 || a.protocol.is_some() || a.port.is_some() || a.local_ip.is_some() || a.remote_ip.is_some() || !a.state.is_empty() || a.listen || a.established || a.timewait || a.closewait || a.finwait {
            return Err("baseline requires unfiltered sockets".into());
        }
        let mut b = Vec::new();
        fs::File::open(path)?.take(a.max_bytes.saturating_add(1) as u64).read_to_end(&mut b)?;
        if b.len()>a.max_bytes {
            return Err("baseline exceeds byte budget".into());
        }
        Some(serde_json::from_slice(&b)?)
    } else {
        None
    };
    let mut previous: Option<(Snapshot, Instant)>=None;
    let mut frames = 0;
    loop {
        let now = Instant::now();
        let mut s = collect(&a);
        if let Some((old, t)) = &previous {
            history(&mut s, old, now.duration_since(*t).as_secs_f64());
        }
        if let Some(old) = &baseline {
            if s.complete && old.complete {
                let b = inventory(old);
                let c = inventory(&s);
                s.drift.insert("added inventory".into(), c.difference(&b).cloned().collect());
                s.drift.insert("removed inventory".into(), b.difference(&c).cloned().collect());
            } else {
                s.drift.insert("unknown drift".into(), vec!["Incomplete collection".into()]);
            }
        }
        let content = render(&s, &a)?;
        if let Some(path) = &a.output {
            let tmp = path.with_extension(format!("tmp-{}", std::process::id()));
            let mut f = fs::OpenOptions::new().write(true).create_new(true).open(&tmp)?;
            let result = ( || -> io::Result<()> {
                f.write_all(content.as_bytes())?;
                f.write_all(b"\n")?;
                f.sync_all()?;
                fs::rename(&tmp, path)
            })();
            if result.is_err() {
                let _ = fs::remove_file(&tmp);
            }
            result?;
        } else {
            if a.watch.is_some() && io::stdout().is_terminal() && !a.json && !a.csv && !a.prometheus {
                print!("\x1b[2J\x1b[H");
            }
            println!("{content}");
            io::stdout().flush()?;
        }
        frames += 1;
        if a.watch.is_none() || a.frames.is_some_and(|n|frames>=n) {
            return Ok(if s.complete {
                0
            } else {
                2
            });
        }
        previous = Some((s, now));
        std::thread::sleep(Duration::from_secs(a.watch.unwrap_or(2)));
    }
}

// Program entry point
fn main() {
    match run(Args::parse()) {
        Ok(code) => std::process::exit(code),
        Err(e) => {
            eprintln!("{}", clean(&e.to_string()));
            std::process::exit(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ipv4_endpoint() {
        if cfg!(target_endian = "little") {
            assert_eq!(endpoint("0100007F:0050"), Some(("127.0.0.1".parse().unwrap(), 80)));
        }
    }
    #[test]
    fn ipv6_network_order() {
        assert_eq!(address("00000000000000000000000000000001", false), Some("::1".parse().unwrap()));
    }
    #[test]
    fn malformed_socket() {
        assert!(socket("bad", 4, "TCP").is_none());
    }
    #[test]
    fn default_route() {
        let r = route("eth0 00000000 0100007F 0003 0 0 100 00000000", false).unwrap();
        assert_eq!(r.destination.prefix_len(), 0);
    }
}
