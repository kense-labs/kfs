// KFS — 100% Pure-K High-Assurance S3 Object Storage
import os;
import src.interfaces.cli;

fn main() {
    exit(cli::main_cli() as! i32);
}
