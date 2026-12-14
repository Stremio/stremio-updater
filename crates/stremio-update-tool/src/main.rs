mod delegate;
mod keys;
mod live;
mod osverify;
mod publish;
mod s3;
mod util;

use std::process::ExitCode;

use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(
    name = "stremio-update-tool",
    version,
    about = "Signs and verifies Stremio desktop update descriptors"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    #[command(about = "Generate root-1, root-2 and release-k1 composite keys")]
    Keygen(keys::KeygenArgs),
    #[command(about = "Sign a release-key delegation with one or more root keys")]
    Delegate(delegate::DelegateArgs),
    #[command(about = "Sign and upload descriptors for a tag's S3 installers")]
    Publish(publish::PublishArgs),
    #[command(about = "Re-sign an rc tag as stable after checking its rc descriptors")]
    Promote(publish::PromoteArgs),
    #[command(about = "Verify an installer's native OS code signature")]
    VerifyOs(osverify::VerifyOsArgs),
    #[command(about = "Check live update endpoints, descriptors and installers")]
    VerifyLive(live::VerifyLiveArgs),
}

fn main() -> ExitCode {
    let result = match Cli::parse().command {
        Command::Keygen(args) => keys::keygen(args).map(|_| ExitCode::SUCCESS),
        Command::Delegate(args) => delegate::run(args).map(|_| ExitCode::SUCCESS),
        Command::Publish(args) => publish::run_publish(args).map(|_| ExitCode::SUCCESS),
        Command::Promote(args) => publish::run_promote(args).map(|_| ExitCode::SUCCESS),
        Command::VerifyOs(args) => osverify::run(args).map(|_| ExitCode::SUCCESS),
        Command::VerifyLive(args) => live::run(args),
    };
    result.unwrap_or_else(|error| {
        eprintln!("error: {error:#}");
        ExitCode::FAILURE
    })
}
