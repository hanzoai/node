fn main() -> zapdb::Result<()> {
    let db = zapdb::Database::builder(".fjall_data").open()?;
    let items = db.keyspace("items", zapdb::KeyspaceCreateOptions::default)?;

    assert_eq!(0, items.len()?);

    println!("OK");

    Ok(())
}
