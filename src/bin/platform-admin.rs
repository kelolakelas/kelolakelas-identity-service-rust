#[tokio::main]
async fn main() -> Result<(), &'static str> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let usage = "usage: platform-admin --user-id UUID";
    let [flag, raw] = args.as_slice() else {
        return Err(usage);
    };
    if flag != "--user-id" && flag != "-user-id" {
        return Err(usage);
    }
    let id = uuid::Uuid::parse_str(raw).map_err(|_| usage)?;
    if id.is_nil() {
        return Err(usage);
    }
    kelolakelas_identity_service_rust::runtime::grant_platform_admin(id).await
}
