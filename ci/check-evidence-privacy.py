"""Fail if source evidence privacy protections are accidentally relaxed."""
from pathlib import Path
import xml.etree.ElementTree as ET

root=Path(__file__).resolve().parents[1]/"app/src/main"
ns="{http://schemas.android.com/apk/res/android}"
manifest=ET.parse(root/"AndroidManifest.xml").getroot()
app=manifest.find("application")
assert app is not None
assert app.get(ns+"allowBackup")=="false"
assert app.get(ns+"usesCleartextTraffic")=="false"
assert app.get(ns+"fullBackupContent")=="@xml/backup_rules"
assert app.get(ns+"dataExtractionRules")=="@xml/data_extraction_rules"
assert app.get(ns+"networkSecurityConfig")=="@xml/network_security_config"
for permission in manifest.findall("uses-permission"):
    assert permission.get(ns+"name") not in {
        "android.permission.MANAGE_EXTERNAL_STORAGE","android.permission.READ_SMS",
        "android.permission.READ_CALL_LOG","android.permission.QUERY_ALL_PACKAGES",
        "android.permission.REQUEST_INSTALL_PACKAGES"
    }
for component in app:
    if component.get(ns+"exported")=="true":
        assert component.get(ns+"name") in {".MainActivity",".vpn.NetShieldVpnService"}
        if component.tag=="service":
            assert component.get(ns+"permission")=="android.permission.BIND_VPN_SERVICE"
domains={"root","file","database","sharedpref","external","device_root","device_file","device_database","device_sharedpref"}
def excluded(element):
    assert element is not None
    assert {e.attrib["domain"] for e in element.findall("exclude") if e.attrib.get("path")=="."}==domains
    assert not element.findall("include")
excluded(ET.parse(root/"res/xml/backup_rules.xml").getroot())
rules=ET.parse(root/"res/xml/data_extraction_rules.xml").getroot()
excluded(rules.find("cloud-backup"))
excluded(rules.find("device-transfer"))
net=ET.parse(root/"res/xml/network_security_config.xml").getroot()
assert net.find("base-config").get("cleartextTrafficPermitted")=="false"
assert not net.findall("debug-overrides")
assert not net.findall(".//domain-config")
assert {x.get("src") for x in net.findall(".//certificates")}=={"system"}
print("PASS: source evidence privacy rules")
