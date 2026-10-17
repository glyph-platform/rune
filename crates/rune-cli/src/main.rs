use clap::{Parser, Subcommand};
use std::path::PathBuf;
use tracing_subscriber::EnvFilter;

use iroh_p2p_core::Identity;
use rune_daemon::{DaemonClient, DaemonRequest, DaemonResponse, DaemonServer, DaemonState};

#[derive(Parser, Debug)]
#[command(
    name = "rune",
    author = "Rune Contributors",
    version = "0.1.0",
    about = "Decentralized P2P Mesh VPN powered by iroh QUIC datagrams"
)]
struct Cli {
    #[arg(short, long, default_value = "127.0.0.1:48123")]
    daemon: String,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Network operations
    Net {
        #[command(subcommand)]
        cmd: NetCommands,
    },
    /// Show current VPN tunnel status
    Status,
    /// List connected peers in the mesh
    Peers,
    /// Stop current VPN connection
    Down,
    /// Manage the background daemon
    Daemon {
        #[command(subcommand)]
        cmd: DaemonCommands,
    },
}

#[derive(Subcommand, Debug)]
enum NetCommands {
    /// Initialize a new Rune mesh network as host
    Init {
        #[arg(long, default_value = "10.0.0.0/24")]
        cidr: String,
        #[arg(long, default_value = "Rune-Mesh")]
        name: String,
        #[arg(long)]
        mock: bool,
    },
    /// Join an existing Rune mesh network using a ticket
    Join {
        ticket: String,
        #[arg(long, default_value = "rune-node")]
        hostname: String,
        #[arg(long)]
        mock: bool,
    },
}

#[derive(Subcommand, Debug)]
enum DaemonCommands {
    /// Run the daemon in foreground
    Run {
        #[arg(short, long, default_value = "127.0.0.1:48123")]
        bind: String,
    },
}

fn default_identity_path() -> PathBuf {
    let base = std::env::var("USERPROFILE")
        .or_else(|_| std::env::var("HOME"))
        .unwrap_or_else(|_| ".".into());
    PathBuf::from(base).join(".rune").join("identity.key")
}

fn load_or_create_identity() -> anyhow::Result<Identity> {
    let path = default_identity_path();
    Identity::load_or_create(&path)
        .map_err(|e| anyhow::anyhow!("Failed to load/create identity: {e}"))
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();
    let client = DaemonClient::new(&cli.daemon);

    match cli.command {
        Commands::Daemon { cmd } => match cmd {
            DaemonCommands::Run { bind } => {
                let identity = load_or_create_identity()?;
                println!(
                    "Starting Rune Daemon with Node ID: {}",
                    identity.endpoint_id().to_hex()
                );
                let state = DaemonState::new(identity);
                let server = DaemonServer::new(state);
                server.run(Some(&bind)).await?;
            }
        },
        Commands::Net { cmd } => match cmd {
            NetCommands::Init { cidr, name, mock } => {
                if client.is_running().await {
                    let req = DaemonRequest::InitNetwork {
                        name,
                        cidr,
                        use_mock_tun: mock,
                    };
                    match client.send_request(&req).await {
                        Ok(DaemonResponse::InitResult {
                            ticket,
                            host_ip,
                            cidr,
                        }) => {
                            println!("\n  Rune Network Initialized Successfully!");
                            println!("  --------------------------------------");
                            println!("  Virtual IP : {}", host_ip);
                            println!("  Subnet CIDR: {}", cidr);
                            println!("\n  Join Ticket (share this with peers):\n");
                            println!("  {}\n", ticket);
                        }
                        Ok(DaemonResponse::Error { message }) => {
                            eprintln!("Error initializing network: {}", message);
                        }
                        Ok(other) => eprintln!("Unexpected response: {:?}", other),
                        Err(e) => eprintln!("Daemon error: {}", e),
                    }
                } else {
                    println!("Daemon is not running. Starting standalone host session...");
                    let identity = load_or_create_identity()?;
                    let mut state = DaemonState::new(identity);
                    match state.init_network(name, cidr, mock).await {
                        Ok(DaemonResponse::InitResult {
                            ticket,
                            host_ip,
                            cidr,
                        }) => {
                            println!("\n  Rune Network Initialized Successfully!");
                            println!("  --------------------------------------");
                            println!("  Virtual IP : {}", host_ip);
                            println!("  Subnet CIDR: {}", cidr);
                            println!("\n  Join Ticket (share this with peers):\n");
                            println!("  {}\n", ticket);
                            println!(
                                "  Running network host in foreground (Press Ctrl+C to stop)..."
                            );
                            tokio::signal::ctrl_c().await?;
                            println!("\n  Shutting down...");
                            state.teardown();
                        }
                        Ok(DaemonResponse::Error { message }) => {
                            eprintln!("Error: {}", message);
                        }
                        Err(e) => eprintln!("Error: {}", e),
                        _ => {}
                    }
                }
            }
            NetCommands::Join {
                ticket,
                hostname,
                mock,
            } => {
                if client.is_running().await {
                    let req = DaemonRequest::JoinNetwork {
                        ticket,
                        hostname,
                        use_mock_tun: mock,
                    };
                    match client.send_request(&req).await {
                        Ok(DaemonResponse::JoinResult {
                            assigned_ip,
                            subnet_prefix,
                            host_endpoint,
                        }) => {
                            println!("\n  Joined Rune Mesh Network Successfully!");
                            println!("  --------------------------------------");
                            println!("  Assigned Virtual IP: {}/{}", assigned_ip, subnet_prefix);
                            println!("  Network Host ID    : {}", host_endpoint);
                        }
                        Ok(DaemonResponse::Error { message }) => {
                            eprintln!("Error joining network: {}", message);
                        }
                        Ok(other) => eprintln!("Unexpected response: {:?}", other),
                        Err(e) => eprintln!("Daemon error: {}", e),
                    }
                } else {
                    println!("Daemon is not running. Starting standalone client session...");
                    let identity = load_or_create_identity()?;
                    let mut state = DaemonState::new(identity);
                    match state.join_network(ticket, hostname, mock).await {
                        Ok(DaemonResponse::JoinResult {
                            assigned_ip,
                            subnet_prefix,
                            host_endpoint,
                        }) => {
                            println!("\n  Joined Rune Mesh Network Successfully!");
                            println!("  --------------------------------------");
                            println!("  Assigned Virtual IP: {}/{}", assigned_ip, subnet_prefix);
                            println!("  Network Host ID    : {}", host_endpoint);
                            println!("  Connected to mesh in foreground (Press Ctrl+C to stop)...");
                            tokio::signal::ctrl_c().await?;
                            println!("\n  Shutting down...");
                            state.teardown();
                        }
                        Ok(DaemonResponse::Error { message }) => {
                            eprintln!("Error: {}", message);
                        }
                        Err(e) => eprintln!("Error: {}", e),
                        _ => {}
                    }
                }
            }
        },
        Commands::Status => {
            if !client.is_running().await {
                println!("Rune daemon is NOT running at {}", cli.daemon);
                println!("(To start it, run `rune daemon run` or initialize with `rune net init`)");
                return Ok(());
            }
            match client.send_request(&DaemonRequest::Status).await {
                Ok(DaemonResponse::StatusResult {
                    running,
                    role,
                    virtual_ip,
                    network_name,
                    endpoint_id,
                    peers_count,
                }) => {
                    println!("\n  Rune Status");
                    println!("  -----------");
                    println!(
                        "  State       : {}",
                        if running { "Active" } else { "Idle" }
                    );
                    println!("  Role        : {}", role);
                    println!(
                        "  Virtual IP  : {}",
                        virtual_ip.unwrap_or_else(|| "none".into())
                    );
                    println!(
                        "  Network     : {}",
                        network_name.unwrap_or_else(|| "none".into())
                    );
                    println!("  Node ID     : {}", endpoint_id);
                    println!("  Active Peers: {}", peers_count);
                    println!();
                }
                Ok(other) => eprintln!("Unexpected response: {:?}", other),
                Err(e) => eprintln!("Failed to retrieve status: {}", e),
            }
        }
        Commands::Peers => {
            if !client.is_running().await {
                eprintln!("Rune daemon is not running.");
                return Ok(());
            }
            match client.send_request(&DaemonRequest::Peers).await {
                Ok(DaemonResponse::PeersResult { peers }) => {
                    if peers.is_empty() {
                        println!("No peers currently connected.");
                    } else {
                        println!("\n  Active Mesh Peers ({})", peers.len());
                        println!(
                            "  {:<16} {:<18} {:<24}",
                            "Virtual IP", "Hostname", "Direct Sockets"
                        );
                        println!("  -------------------------------------------------------------");
                        for p in peers {
                            let addrs_str = if p.direct_addrs.is_empty() {
                                "via relay".to_string()
                            } else {
                                p.direct_addrs
                                    .iter()
                                    .map(|a| a.to_string())
                                    .collect::<Vec<_>>()
                                    .join(", ")
                            };
                            println!(
                                "  {:<16} {:<18} {:<24}",
                                p.virtual_ip, p.hostname, addrs_str
                            );
                        }
                        println!();
                    }
                }
                Ok(other) => eprintln!("Unexpected response: {:?}", other),
                Err(e) => eprintln!("Failed to retrieve peers: {}", e),
            }
        }
        Commands::Down => {
            if !client.is_running().await {
                eprintln!("Rune daemon is not running.");
                return Ok(());
            }
            match client.send_request(&DaemonRequest::Down).await {
                Ok(DaemonResponse::DownResult { success }) => {
                    if success {
                        println!("VPN tunnel disconnected successfully.");
                    } else {
                        println!("No active VPN session was running.");
                    }
                }
                Ok(other) => eprintln!("Unexpected response: {:?}", other),
                Err(e) => eprintln!("Error: {}", e),
            }
        }
    }

    Ok(())
}
