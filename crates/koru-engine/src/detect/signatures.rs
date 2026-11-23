//! Signatures for specific, widely exploited product vulnerabilities.
//!
//! The other detectors recognise attack techniques. These requests carry no
//! technique a parser could see (the endpoint itself is the hole), so they
//! are matched by what they ask for.

use super::util::{excerpt, has};
use crate::decode::url_decode;
use crate::{Category, Detector, Finding, Request, Severity};

pub struct Signatures;

struct Signature {
    id: &'static str,
    what: &'static str,
    /// Every one must occur in the decoded, lowercased path.
    path: &'static [&'static str],
    /// Every one must occur in the decoded, lowercased query or body.
    data: &'static [&'static str],
}

const SIGNATURES: &[Signature] = &[
    Signature { id: "f5-bigip-util-bash", what: "F5 BIG-IP iControl REST shell endpoint (CVE-2021-22986, CVE-2022-1388)", path: &["/mgmt/tm/util/bash"], data: &[] },
    Signature { id: "f5-bigip-tmui", what: "F5 BIG-IP TMUI path bypass (CVE-2020-5902)", path: &["/tmui/login.jsp/..;/"], data: &[] },
    Signature { id: "cisco-asa-translation-table", what: "Cisco ASA file read (CVE-2020-3452)", path: &["+cscot+/translation-table"], data: &["textdomain=", "+cscoe+"] },
    Signature { id: "joomla-config-leak", what: "Joomla configuration disclosure (CVE-2023-23752)", path: &["/api/index.php/v1/config/application"], data: &["public=true"] },
    Signature { id: "joomla-users-leak", what: "Joomla user list disclosure (CVE-2023-23752)", path: &["/api/index.php/v1/users"], data: &["public=true"] },
    Signature { id: "coremail-config-dump", what: "Coremail configuration dump", path: &["/mailsms/s"], data: &["dumpconfig="] },
    Signature { id: "confluence-widget-template", what: "Confluence widget connector file read (CVE-2019-3396)", path: &["/rest/tinymce/1/macro/preview"], data: &["_template"] },
    Signature { id: "drupal-render-array", what: "Drupal render array injection (CVE-2018-7600)", path: &[], data: &["[#post_render]"] },
    Signature { id: "drupal-render-array", what: "Drupal render array injection (CVE-2018-7600)", path: &[], data: &["[#lazy_builder]"] },
    Signature { id: "drupal-render-array", what: "Drupal render array injection (CVE-2018-7600)", path: &[], data: &["element_parents=", "#value"] },
    Signature { id: "dedecms-runphp", what: "DedeCMS template tag running PHP", path: &[], data: &["{dede:", "runphp"] },
    Signature { id: "metinfo-thumb", what: "MetInfo thumb.php file read", path: &["thumb.php"], data: &["dir=http\\"] },
    Signature { id: "elfinder-archive-args", what: "elFinder archive argument injection (CVE-2021-32682)", path: &["connector.minimal.php"], data: &["cmd=archive", "name=-"] },
    Signature { id: "druid-sampler-jndi", what: "Apache Druid Kafka sampler JNDI injection (CVE-2023-25194)", path: &["/druid/indexer/v1/sampler"], data: &["jndiloginmodule"] },
    Signature { id: "spring-actuator-gateway", what: "Spring Cloud Gateway actuator route injection (CVE-2022-22947)", path: &["/actuator/gateway/routes/"], data: &["#{"] },
    Signature { id: "spring4shell", what: "Spring class loader manipulation (CVE-2022-22965)", path: &[], data: &["class.module.classloader"] },
    Signature { id: "exchange-proxyshell", what: "Exchange autodiscover path confusion (ProxyShell)", path: &["/autodiscover/autodiscover.json"], data: &["/mapi/"] },
    Signature { id: "exchange-proxyshell", what: "Exchange autodiscover path confusion (ProxyShell)", path: &["/autodiscover/autodiscover.json"], data: &["powershell"] },
    Signature { id: "vmware-vcenter-uploadova", what: "vCenter uploadova endpoint (CVE-2021-21972)", path: &["/ui/vropspluginui/rest/services/uploadova"], data: &[] },
    Signature { id: "citrix-adc-traversal", what: "Citrix ADC path traversal (CVE-2019-19781)", path: &["/vpn/../vpns/"], data: &[] },
    Signature { id: "pulse-secure-file-read", what: "Pulse Secure file read (CVE-2019-11510)", path: &["/dana-na/", "/dana/html5acc/guacamole/"], data: &[] },
    Signature { id: "fortios-lang-traversal", what: "FortiOS SSL VPN file read (CVE-2018-13379)", path: &["/remote/fgt_lang"], data: &["lang=", ".."] },
    Signature { id: "thinkphp-invoke", what: "ThinkPHP controller invocation", path: &[], data: &["invokefunction", "call_user_func"] },
    Signature { id: "weblogic-console-bypass", what: "WebLogic console authentication bypass (CVE-2020-14882)", path: &["/console/", "console.portal"], data: &["handle="] },
    Signature { id: "gitlab-exiftool", what: "GitLab image upload to ExifTool (CVE-2021-22205)", path: &["/uploads/user"], data: &["(metadata", "copyright"] },
    Signature { id: "php-cgi-args", what: "PHP-CGI argument injection (CVE-2012-1823, CVE-2024-4577)", path: &[], data: &["allow_url_include", "auto_prepend_file"] },
    Signature { id: "phpunit-eval-stdin", what: "PHPUnit eval-stdin.php (CVE-2017-9841)", path: &["phpunit", "eval-stdin.php"], data: &[] },
    Signature { id: "solr-config-params", what: "Apache Solr Velocity template injection (CVE-2019-17558)", path: &["/solr/", "/select"], data: &["v.template.custom"] },
];

/// The query string and body, decoded once and lowercased, capped.
fn data_of(req: &Request<'_>) -> Vec<u8> {
    const CAP: usize = 64 * 1024;
    let query = req.target.iter().position(|&b| b == b'?').map_or(&[][..], |i| &req.target[i + 1..]);
    let mut out = Vec::with_capacity(query.len() + req.body.len().min(CAP) + 1);
    for part in [query, &req.body[..req.body.len().min(CAP)]] {
        match url_decode(part, true) {
            Some(d) => out.extend_from_slice(&d),
            None => out.extend_from_slice(part),
        }
        out.push(b'\n');
    }
    out.make_ascii_lowercase();
    out
}

impl Detector for Signatures {
    fn name(&self) -> &'static str {
        "signature"
    }

    fn detect(&self, req: &Request<'_>, out: &mut Vec<Finding>) {
        let raw_path = req.target.split(|&b| b == b'?').next().unwrap_or(req.target);
        let mut path = url_decode(raw_path, false).unwrap_or_else(|| raw_path.to_vec());
        path.make_ascii_lowercase();
        let mut data: Option<Vec<u8>> = None;
        for sig in SIGNATURES {
            if !sig.path.iter().all(|p| has(&path, p)) {
                continue;
            }
            if !sig.data.is_empty() {
                let data = data.get_or_insert_with(|| data_of(req));
                if !sig.data.iter().all(|d| has(data, d)) {
                    continue;
                }
            }
            out.push(Finding {
                category: Category::Rule,
                severity: Severity::Critical,
                source: "signature",
                location: sig.id.to_string(),
                decoded_via: Vec::new(),
                message: sig.what.to_string(),
                evidence: excerpt(req.target),
            });
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hit(method: &str, target: &str, body: &str) -> Option<String> {
        let req = Request { method, target: target.as_bytes(), headers: vec![], body: body.as_bytes() };
        let mut out = Vec::new();
        Signatures.detect(&req, &mut out);
        out.first().map(|f| f.location.clone())
    }

    #[test]
    fn known_exploits() {
        assert_eq!(hit("POST", "/mgmt/tm/util/bash", r#"{"command":"run","utilCmdArgs":"-c id"}"#).as_deref(), Some("f5-bigip-util-bash"));
        assert_eq!(hit("GET", "/%2bCSCOT%2b/translation-table?type=mst&textdomain=/%2bCSCOE%2b/portal_inc.lua&default-language&lang=../", "").as_deref(), Some("cisco-asa-translation-table"));
        assert_eq!(hit("GET", "/api/index.php/v1/config/application?public=true", "").as_deref(), Some("joomla-config-leak"));
        assert_eq!(hit("POST", "/user/register?element_parents=account/mail/%23value&ajax_form=1", "form_id=user_register_form&mail[#post_render][]=exec&mail[#markup]=id").as_deref(), Some("drupal-render-array"));
        assert_eq!(hit("GET", "/tag_test_action.php?partcode={dede:field%20name=%27source%27%20runphp=%27yes%27}echo%201{/dede:field}", "").as_deref(), Some("dedecms-runphp"));
        assert_eq!(hit("POST", "/x", "class.module.classLoader.resources.context.parent.pipeline.first.pattern=x").as_deref(), Some("spring4shell"));
    }

    #[test]
    fn ordinary_requests() {
        assert_eq!(hit("GET", "/api/index.php/v1/articles?page=2", ""), None);
        assert_eq!(hit("GET", "/user/register", ""), None);
        assert_eq!(hit("POST", "/rest/api/content", r#"{"title":"template ideas"}"#), None);
        assert_eq!(hit("GET", "/console/", ""), None);
        assert_eq!(hit("GET", "/blog/2024/price-is-${amount}", ""), None);
    }
}
