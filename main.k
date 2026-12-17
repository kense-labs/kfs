// KFS — 100% Pure-K High-Assurance S3 Object Storage
import os;
import src.interfaces.cli;

fn main() {
    let argv = args();
    exit(cli::main_cli(argv[..]) as! i32);
}
