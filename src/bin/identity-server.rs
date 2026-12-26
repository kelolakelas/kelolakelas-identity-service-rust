#[tokio::main]
async fn main() -> Result<(), &'static str> {
    kelolakelas_identity_service_rust::runtime::run().await
}
