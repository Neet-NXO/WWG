//! 国家和城市的列表，以及地区数据库的下载和更换。

use super::*;
use serde::Deserialize;

impl Api {
    /// 换上新的地区数据库，再照它重查每台设备在哪里。调用前要先占住位置。
    fn replace_geo(&self, get: impl FnOnce(&Geo, bool) -> std::result::Result<(), String>) -> std::result::Result<(), String> {
        let st = self.store.get();
        let cities = st.as_ref().is_some_and(|s| {
            let mut all = s.posture_checks.values().filter_map(|c| c.checks.geo_location_check.as_ref()).flat_map(|g| &g.locations);
            all.any(|l| !l.city_name.is_empty())
        });
        let r = get(&self.geo, cities).and_then(|()| {
            let look = |s: &mut State, _: &mut Log| {
                s.peers.values_mut().for_each(|p| p.place = self.geo.find(p.from));
                Ok(())
            };
            if st.is_some() { self.change(&Who::default(), look).map_err(|f| f.message) } else { Ok(()) }
        });
        self.geo.end(&r);
        r
    }
    /// 命令行用：下载，或者启用已经放在 [`crate::GEO_UPLOAD`] 的文件。做完才返回，下载可能要几分钟。
    pub fn update_geo(&self, download: Option<bool>) -> std::result::Result<(), String> {
        if !self.geo.begin() {
            return Err("正在下载或更换，请稍后再试".into());
        }
        self.replace_geo(|g, need| match download {
            Some(cities) => g.download(cities, need),
            None => g.uploaded(need),
        })
    }
    /// 现在用的是哪一份数据。
    pub fn geo_status(&self) -> Value {
        serde_json::to_value(self.geo.status()).expect("总能写成 JSON")
    }
}

#[derive(Deserialize)]
struct Want {
    #[serde(default)]
    cities: bool,
}

impl Ctx<'_> {
    pub(super) fn places(&self, method: &str, path: &[&str]) -> Result<Option<Response>> {
        let missing = || Fail::precondition("还没有地区数据库，请先下载。");
        match (method, path) {
            ("GET", ["locations", "countries"]) => {
                self.need("posture_checks", Op::Read)?;
                let all = self.api.geo.countries().ok_or_else(missing)?;
                ok(&all.iter().map(|(code, name)| json!({"country_code": code, "country_name": name})).collect::<Vec<_>>())
            }
            ("GET", ["locations", "countries", code, "cities"]) => {
                self.need("posture_checks", Op::Read)?;
                if self.api.geo.has() == Some(false) {
                    return Err(Fail::precondition("现在的地区数据只到国家，要选城市，请先下载带城市的版本。"));
                }
                let all = self.api.geo.cities(&code.to_ascii_uppercase()).ok_or_else(missing)?;
                ok(&all.iter().map(|(name, id)| json!({"city_name": name, "geoname_id": id})).collect::<Vec<_>>())
            }
            // 设备列表上也要注明数据来源，所以谁都可以看。
            ("GET", ["wwg", "geo"]) => ok(&self.api.geo.status()),
            ("POST", ["wwg", "geo"]) => {
                self.need("posture_checks", Op::Create)?;
                let w: Want = self.body()?;
                if !self.api.geo.begin() {
                    return Err(Fail::new(409, "正在下载，请等它完成。"));
                }
                let api = self.api.clone();
                std::thread::spawn(move || api.replace_geo(|g, need| g.download(w.cities, need)));
                ok(&self.api.geo.status())
            }
            _ => Ok(None),
        }
    }
    /// 建立或修改地区检查时，要先有能用的数据。
    pub(super) fn geo_ready(&self) -> Result<()> {
        let v: Value = serde_json::from_slice(&self.req.body).unwrap_or_default();
        let check = &v["checks"]["geo_location_check"];
        let cities = check["locations"].as_array().is_some_and(|l| l.iter().any(|l| l["city_name"].as_str().is_some_and(|c| !c.is_empty())));
        match self.api.geo.has() {
            _ if check.is_null() => Ok(()),
            None => Err(Fail::precondition("还没有地区数据库，请先下载。")),
            Some(false) if cities => Err(Fail::precondition("现在的地区数据只到国家，要按城市限制，请先下载带城市的版本。")),
            _ => Ok(()),
        }
    }
}
