use tokio::task::spawn_blocking;

#[tokio::main]
async fn main() -> zapdb::Result<()> {
    let db = zapdb::Database::builder(".fjall_data").open()?;
    let items = db.keyspace("items", zapdb::KeyspaceCreateOptions::default)?;

    {
        let items = items.clone();
        spawn_blocking(move || items.insert("hello", "world"))
            .await
            .expect("join failed")?;
    }

    let item = {
        let items = items.clone();
        spawn_blocking(move || items.get("hello"))
            .await
            .expect("join failed")?
    };

    let item = item.expect("should exist");

    assert_eq!(b"world", &*item);

    println!("OK");

    Ok(())
}
