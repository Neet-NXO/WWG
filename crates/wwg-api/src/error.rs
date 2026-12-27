//! 接口的错误。应答格式和状态码与 NetBird 相同：`{"message": …, "code": …}`。

use serde_json::json;

#[derive(Debug, Clone, PartialEq)]
pub struct Fail {
    pub code: u16,
    pub message: String,
    /// 只有 429 使用。
    pub retry_after: Option<u32>,
    /// 密码正确，只差两步验证码。
    pub totp_required: bool,
}

pub type Result<T> = std::result::Result<T, Fail>;

impl Fail {
    pub fn new(code: u16, message: impl Into<String>) -> Fail {
        Fail { code, message: message.into(), retry_after: None, totp_required: false }
    }
    pub fn bad(m: impl Into<String>) -> Fail {
        Fail::new(400, m)
    }
    pub fn unauthorized(m: impl Into<String>) -> Fail {
        Fail::new(401, m)
    }
    pub fn denied(m: impl Into<String>) -> Fail {
        Fail::new(403, m)
    }
    pub fn missing(what: &str) -> Fail {
        Fail::new(404, format!("找不到{what}，它可能已被删除。"))
    }
    pub fn conflict(m: impl Into<String>) -> Fail {
        Fail::new(409, m)
    }
    pub fn precondition(m: impl Into<String>) -> Fail {
        Fail::new(412, m)
    }
    pub fn invalid(m: impl Into<String>) -> Fail {
        Fail::new(422, m)
    }
    pub fn internal(m: impl Into<String>) -> Fail {
        Fail::new(500, m)
    }

    pub fn body(&self) -> Vec<u8> {
        let mut v = json!({"message": self.message, "code": self.code});
        if self.totp_required {
            v["totp_required"] = true.into();
        }
        v.to_string().into_bytes()
    }
}
