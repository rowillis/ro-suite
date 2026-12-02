# ro-suite

Minimal Rust workspace seed for the **Reliable Outcomes** suite (`ro-concepts`, `ro-composer`, `ro-conductor`, `ro-control`), initially hosting [`crates/suite-contracts`](crates/suite-contracts/) so standalone [`ro-core`](../ro-core) (`DEL-02`) builds directly against the shared contract seam from Slice 1 onward.

Once `DEL-01` begins, Cloudflare Workers (`workers-rs`), Durable Objects, and shared suite domain crates expand here cleanly under this workspace.
