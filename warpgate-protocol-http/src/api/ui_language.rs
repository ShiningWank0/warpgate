//! The signed-in user's own web UI language (fork addition).
//!
//! Only the caller's own choice is written: the user comes from the session
//! or the user's API token, and the request cannot name another user. The
//! choice is read back through `GET /info`.

use poem_openapi::payload::Json;
use poem_openapi::{ApiResponse, Object, OpenApi};
use warpgate_common::WarpgateError;
use warpgate_core::ui_language::{SetUiLanguageError, set_ui_language};
use warpgate_db_entities::UserUiLanguage::UiLanguage;

use crate::api::auth_scheme::FullUser;

pub struct Api;

#[derive(Object)]
struct UiLanguageRequest {
    language: UiLanguage,
}

#[derive(Object)]
struct UiLanguageResponse {
    language: UiLanguage,
}

#[derive(ApiResponse)]
enum SetUiLanguageResponse {
    #[oai(status = 200)]
    Ok(Json<UiLanguageResponse>),
}

#[OpenApi]
impl Api {
    #[oai(
        path = "/profile/ui-language",
        method = "put",
        operation_id = "set_my_ui_language"
    )]
    async fn api_set_ui_language(
        &self,
        ctx: FullUser,
        body: Json<UiLanguageRequest>,
    ) -> Result<SetUiLanguageResponse, WarpgateError> {
        let language = body.language;
        set_ui_language(&ctx.services().db, ctx.user.id, language)
            .await
            .map_err(|e| match e {
                // The user was deleted while the request ran
                SetUiLanguageError::NotFound => {
                    WarpgateError::UserNotFound(ctx.user.username.clone())
                }
                SetUiLanguageError::Db(e) => e.into(),
            })?;
        Ok(SetUiLanguageResponse::Ok(Json(UiLanguageResponse {
            language,
        })))
    }
}
