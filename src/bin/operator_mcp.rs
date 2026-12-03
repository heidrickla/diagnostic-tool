//! The agent adapter: an MCP server over stdio whose tools drive support sessions through the
//! relay's `/operator/ws`, as the technician's dashboard does. The relay is named in the MCP
//! server's configuration: `operator_mcp --relay https://<relay host>`.
use diagnostics::operator_tools::{AgentTools, Config, Relay};
use rmcp::{transport::stdio, ServiceExt};

const USAGE: &str = "usage: operator_mcp --relay https://<relay host>";

/// The relay origin from `--relay <origin>`, the only argument.
fn relay_origin(args: &[String]) -> Result<&str, String> {
    match args {
        [flag, origin] if flag == "--relay" => Ok(origin),
        _ => Err(USAGE.into()),
    }
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let run = async {
        let config = Config::new(relay_origin(&args)?)?;
        let service = AgentTools::new(Relay::connect(config))
            .serve(stdio())
            .await
            .map_err(|e| e.to_string())?;
        service.waiting().await.map_err(|e| e.to_string())?;
        Ok::<(), String>(())
    };
    if let Err(error) = run.await {
        eprintln!("operator_mcp: {error}");
        std::process::exit(2);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_relay_comes_from_the_one_argument() {
        let args = |list: &[&str]| list.iter().map(|a| a.to_string()).collect::<Vec<_>>();
        assert_eq!(
            relay_origin(&args(&["--relay", "https://support.example.com"])),
            Ok("https://support.example.com")
        );
        assert_eq!(relay_origin(&args(&[])), Err(USAGE.into()));
        assert_eq!(relay_origin(&args(&["--relay"])), Err(USAGE.into()));
        assert!(Config::new("http://support.example.com").is_err());
        assert!(Config::new("https://support.example.com/operator").is_err());
    }
}
