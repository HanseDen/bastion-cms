//! Running a parsed command: connect, obtain a token, let Keep do the work.

use std::path::Path;

use bastioncms_domain::ResourceRef;
use bastioncms_keep::{AuditSource, StoreError, migrator};
use bastioncms_portcullis::{PageInput, Untrusted, validate_page};
use bastioncms_warden::{CreatePage, CreateSite, EditContent};

use crate::command::Command;
use crate::policy::{operator_admin, service_store};
use crate::{MAX_INPUT_BYTES, MasonError, connect, page_schema, read_limited};

/// Runs `command` (connecting over TLS against `ca` if given) and returns a line for the
/// operator.
pub(crate) async fn run(command: Command<'_>, ca: Option<&str>) -> Result<String, MasonError> {
    let cli = [AuditSource::cli()];
    match command {
        Command::Migrate { url_file } => {
            let pool = connect(url_file, ca).await?;
            migrator()
                .run(pool.pool())
                .await
                .map_err(|_| MasonError::Migrate)?;
            Ok("migrations applied".to_owned())
        }
        Command::CreateSite {
            url_file,
            operator,
            site,
            root,
        } => {
            let admin = operator_admin(connect(url_file, ca).await?, operator);
            let revision = admin
                .setup(async |setup| {
                    let auth = setup
                        .authorize::<CreateSite>(operator)
                        .map_err(|_| StoreError::NotPermitted)?;
                    setup.create_site(&auth, site, root, &cli).await
                })
                .await?;
            Ok(format!("site created (revision {})", revision.get()))
        }
        Command::CreatePage {
            url_file,
            service,
            site,
            parent,
            page,
        } => {
            let store = service_store(connect(url_file, ca).await?, service, site);
            let revision = store
                .transaction(site, async |tx| {
                    let auth = tx
                        .authorize::<CreatePage>(service, ResourceRef::Page(site, parent))
                        .map_err(|_| StoreError::NotPermitted)?;
                    tx.create_page_attributed(&auth, page, &cli).await
                })
                .await?;
            Ok(format!("page created (revision {})", revision.get()))
        }
        Command::SavePage {
            url_file,
            service,
            site,
            page,
            expected,
            input_file,
        } => {
            let text = read_limited(Path::new(input_file), MAX_INPUT_BYTES)?;
            let input: PageInput = serde_json::from_str(&text).map_err(|_| MasonError::Input)?;
            let store = service_store(connect(url_file, ca).await?, service, site);
            let schema = page_schema();
            let revision = store
                .transaction(site, async |tx| {
                    let auth = tx
                        .authorize::<EditContent>(service, ResourceRef::Page(site, page))
                        .map_err(|_| MasonError::Store(StoreError::NotPermitted))?;
                    let record = validate_page(Untrusted::new(input), &schema, tx.tree())
                        .map_err(|_| MasonError::Firewall)?;
                    Ok::<_, MasonError>(
                        tx.save_page_attributed(&auth, record, expected, &cli)
                            .await?,
                    )
                })
                .await?;
            Ok(format!("page saved (revision {})", revision.get()))
        }
    }
}
