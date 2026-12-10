use laravel::db::AnyTransaction;

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .alter("users", |table| {
            table.string("first_name").length(100).nullable().after("name");
            table.string("last_name").length(100).nullable().after("first_name");
            table.string("preferred_first_name").length(100).nullable().after("last_name");
            table.string("netid").length(20).nullable().unique().after("preferred_first_name");
            table.string("uin").length(9).nullable().unique().after("netid");
            table.long_text("access_token").nullable().after("uin");
            table.long_text("id_token").nullable().after("access_token");
            table.long_text("refresh_token").nullable().after("id_token");
            table.json("groups").nullable().after("refresh_token");
        })
        .await
}
