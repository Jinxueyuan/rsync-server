mod auth;
mod config;
mod coordinator;
mod error;
mod handlers;
mod models;
mod util;

pub use coordinator::SyncCoordinator;
use worker::*;

#[event(fetch)]
pub async fn main(req: Request, env: Env, ctx: Context) -> Result<Response> {
    console_error_panic_hook::set_once();
    handlers::handle_fetch(req, env, ctx).await
}
