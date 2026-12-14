/*
    Copyright 2026 SOLTECSIS SOLUCIONES TECNOLOGICAS, SLU
    https://soltecsis.com
    info@soltecsis.com


    This file is part of FWCloud (https://fwcloud.net).

    FWCloud is free software: you can redistribute it and/or modify
    it under the terms of the GNU Affero General Public License as published by
    the Free Software Foundation, either version 3 of the License, or
    (at your option) any later version.

    FWCloud is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
    GNU General Public License for more details.

    You should have received a copy of the GNU General Public License
    along with FWCloud.  If not, see <https://www.gnu.org/licenses/>.
*/

//use std::fmt::{self, Debug};

use actix_web::{http::StatusCode, HttpResponse, ResponseError};
use log::error;
use thiserror::Error;

pub type Result<T> = std::result::Result<T, FwcError>;

#[derive(Error, Debug)]
pub enum FwcError {
    #[error("API key not found")]
    ApiKeyNotFound,

    #[error("Invalid API key")]
    ApiKeyNotValid,

    #[error("Authorization error, access from your IP is not allowed")]
    NotAllowedIP,

    #[error("Not allowed parameter in request")]
    NotAllowedParameter,

    #[error("Directory not found")]
    DirNotFound,

    #[error("Parameter dst_dir must come before any file in the multipart stream")]
    DstDirFirst,

    #[error("At least one file must be included in the request")]
    AtLeastOneFile,

    #[error("Too big file")]
    TooBigFile,

    #[error("Too many files")]
    TooManyFiles,

    #[error("Less files than expected")]
    LessFilesThanExpected,

    #[error("More files than expected")]
    MoreFilesThanExpected,

    #[error("File name was not the expected one")]
    NotExpectedFileName,

    #[error("Only one file expected in request")]
    OnlyOneFileExpected,

    #[error("WebSocket id not found")]
    WebSocketIdNotFound,

    #[error("Invalid WebSocket id")]
    WebSocketIdBad,

    #[error("Too many concurrent WebSocket connections")]
    WebSocketTooMany,

    #[error("Command exit status not 0")]
    CmdExitStatusNotZero,

    #[error("{0}")]
    Internal(&'static str),

    #[error("{0}")]
    BadRequest(String),

    #[error("{message}")]
    CrowdSec {
        code: &'static str,
        message: &'static str,
    },

    #[error("{message}")]
    CrowdSecCommandFailed { message: String },

    #[error("CrowdSec acquisition path '{path}' is already declared in '{conflicting_file_path}'")]
    CrowdSecCollectionAcquisitionPathConflict {
        path: String,
        conflicting_file_path: String,
    },

    #[error(transparent)]
    Validation(#[from] validator::ValidationErrors),

    #[error(transparent)]
    IOError(#[from] std::io::Error),

    #[error(transparent)]
    BlockingError(#[from] actix_web::error::BlockingError),

    #[error(transparent)]
    ActixWebError(#[from] actix_web::Error),

    #[error(transparent)]
    SendError(#[from] std::sync::mpsc::SendError<u8>),
}

impl ResponseError for FwcError {
    fn status_code(&self) -> StatusCode {
        match self {
            FwcError::CrowdSecCollectionAcquisitionPathConflict { .. } => StatusCode::CONFLICT,
            FwcError::CrowdSec { code, .. }
                if *code == crate::crowdsec::errors::TRANSITION_UNSUPPORTED =>
            {
                StatusCode::NOT_IMPLEMENTED
            }
            FwcError::CrowdSec { code, .. }
                if *code == crate::crowdsec::errors::UNINSTALL_CONFIRMATION_REQUIRED =>
            {
                StatusCode::BAD_REQUEST
            }
            FwcError::CrowdSec { code, .. }
                if matches!(
                    *code,
                    crate::crowdsec::errors::INVALID_COMMAND
                        | crate::crowdsec::errors::TRANSITION_INVALID
                        | crate::crowdsec::errors::COLLECTION_INVALID
                        | crate::crowdsec::errors::CONSOLE_INVALID_ENROLLMENT
                        | crate::crowdsec::errors::LAPI_INVALID
                        | crate::crowdsec::errors::MACHINE_INVALID
                ) =>
            {
                StatusCode::BAD_REQUEST
            }
            FwcError::CrowdSec { code, .. }
                if matches!(
                    *code,
                    crate::crowdsec::errors::COLLECTION_TAINTED
                        | crate::crowdsec::errors::TRANSITION_CONFLICT
                        | crate::crowdsec::errors::TRANSITION_RECOVERY_REQUIRED
                        | crate::crowdsec::errors::COLLECTION_CONFLICT
                        | crate::crowdsec::errors::MACHINE_CONFLICT
                        | crate::crowdsec::errors::MACHINE_PROTECTED
                        | crate::crowdsec::errors::MACHINE_REAUTHENTICATION_REQUIRED
                ) =>
            {
                StatusCode::CONFLICT
            }
            FwcError::WebSocketIdBad
            | FwcError::DirNotFound
            | FwcError::OnlyOneFileExpected
            | FwcError::NotAllowedParameter
            | FwcError::BadRequest(_)
            | FwcError::AtLeastOneFile
            | FwcError::Validation(_)
            | FwcError::TooBigFile
            | FwcError::TooManyFiles
            | FwcError::LessFilesThanExpected
            | FwcError::MoreFilesThanExpected
            | FwcError::NotExpectedFileName
            | FwcError::DstDirFirst => StatusCode::BAD_REQUEST,
            FwcError::ApiKeyNotValid | FwcError::ApiKeyNotFound | &FwcError::NotAllowedIP => {
                StatusCode::FORBIDDEN
            }
            FwcError::WebSocketIdNotFound => StatusCode::NOT_FOUND,
            _ => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }

    fn error_response(&self) -> HttpResponse {
        error!("{}", self);
        let body = match self {
            FwcError::CrowdSecCollectionAcquisitionPathConflict {
                path,
                conflicting_file_path,
            } => serde_json::json!({
                "code": crate::crowdsec::errors::COLLECTION_ACQUISITION_PATH_CONFLICT,
                "message": "CrowdSec acquisition path is already declared in another acquisition file",
                "path": path,
                "conflicting_file_path": conflicting_file_path,
            }),
            FwcError::CrowdSec { code, message } => {
                serde_json::json!({ "code": code, "message": message })
            }
            FwcError::CrowdSecCommandFailed { message } => serde_json::json!({
                "code": crate::crowdsec::errors::COMMAND_FAILED,
                "message": message,
            }),
            _ => serde_json::json!({ "message": self.to_string() }),
        };
        HttpResponse::build(self.status_code()).json(body)
    }
}

impl FwcError {
    pub fn crowdsec(code: &'static str, message: &'static str) -> Self {
        Self::CrowdSec { code, message }
    }

    pub fn crowdsec_command_failed(message: impl Into<String>) -> Self {
        Self::CrowdSecCommandFailed {
            message: message.into(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::FwcError;
    use crate::crowdsec::errors;
    use actix_web::{body::to_bytes, http::StatusCode, ResponseError};
    use serde_json::json;

    #[actix_web::test]
    async fn crowdsec_errors_preserve_status_and_json_contract() {
        for (code, expected_status) in [
            (errors::TRANSITION_UNSUPPORTED, StatusCode::NOT_IMPLEMENTED),
            (
                errors::UNINSTALL_CONFIRMATION_REQUIRED,
                StatusCode::BAD_REQUEST,
            ),
            (errors::INVALID_COMMAND, StatusCode::BAD_REQUEST),
            (errors::MACHINE_PROTECTED, StatusCode::CONFLICT),
            (errors::COMMAND_FAILED, StatusCode::INTERNAL_SERVER_ERROR),
        ] {
            let error = FwcError::crowdsec(code, "test error");
            let response = error.error_response();
            assert_eq!(response.status(), expected_status);
            let bytes = to_bytes(response.into_body()).await.unwrap();
            let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(body, json!({ "code": code, "message": "test error" }));
        }
    }

    #[actix_web::test]
    async fn acquisition_conflicts_include_paths_and_conflict_status() {
        let error = FwcError::CrowdSecCollectionAcquisitionPathConflict {
            path: "/var/log/example.log".to_string(),
            conflicting_file_path: "/etc/crowdsec/acquis.d/example.yaml".to_string(),
        };
        let response = error.error_response();
        assert_eq!(response.status(), StatusCode::CONFLICT);
        let bytes = to_bytes(response.into_body()).await.unwrap();
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body["code"], errors::COLLECTION_ACQUISITION_PATH_CONFLICT);
        assert_eq!(body["path"], "/var/log/example.log");
        assert_eq!(
            body["conflicting_file_path"],
            "/etc/crowdsec/acquis.d/example.yaml"
        );
    }

    #[actix_web::test]
    async fn command_and_generic_errors_keep_their_response_shapes() {
        let cases = [
            (
                FwcError::crowdsec_command_failed("safe diagnostic"),
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({ "code": errors::COMMAND_FAILED, "message": "safe diagnostic" }),
            ),
            (
                FwcError::WebSocketIdNotFound,
                StatusCode::NOT_FOUND,
                json!({ "message": "WebSocket id not found" }),
            ),
        ];
        for (error, expected_status, expected_body) in cases {
            let response = error.error_response();
            assert_eq!(response.status(), expected_status);
            let bytes = to_bytes(response.into_body()).await.unwrap();
            let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(body, expected_body);
        }
    }
}
