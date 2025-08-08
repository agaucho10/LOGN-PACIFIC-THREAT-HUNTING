
# Threat Hunting Report - VM `rgaucho`

## 🧪 Scenario Overview

During routine maintenance, the security team was tasked with investigating VMs exposed to the public internet, looking specifically for brute-force login attempts and misconfigurations.

---

## 🔍 1. Preparation
**Hypothesis:**  
During exposure, some VMs may have been subject to brute-force login attempts due to lack of account lockout settings.

---

## 📥 2. Data Collection
**Data Sources:**
- `DeviceInfo`
- `DeviceLogonEvents`

---

## 📊 3. Data Analysis

### ✅ Internet Exposure Check
```kusto
DeviceInfo
| where DeviceName == "rgaucho"
| where IsInternetFacing == true
| order by Timestamp desc
```
- Last internet-facing timestamp: `2025-08-08T17:05:37.5161837Z`

---

### ❌ Brute-force Attempt Detected
```kusto
DeviceLogonEvents
| where DeviceName == "rgaucho"
| where LogonType has_any("Network", "Interactive", "RemoteInteractive", "Unlock")
| where ActionType == "LogonFailed"
| where isnotempty(RemoteIP)
| summarize Attempts = count() by ActionType, RemoteIP, DeviceName
| order by Attempts
```
- IP: `88.214.25.124` — multiple failed logon attempts.

---

### ✅ No Successful Intrusions
```kusto
let RemoteIPsInQuestion = dynamic(["88.214.25.124"]);
DeviceLogonEvents
| where LogonType has_any("Network", "Interactive", "RemoteInteractive", "Unlock")
| where ActionType == "LogonSuccess"
| where RemoteIP has_any(RemoteIPsInQuestion)
```
- No successful logon from the attacker.

---

### 👤 Valid Logon (Owner Only)
```kusto
DeviceLogonEvents
| where LogonType has_any("Network", "Interactive", "RemoteInteractive", "Unlock")
| where ActionType == "LogonSuccess"
| where DeviceName == "rgaucho"
```
- Only user `rgaucho` logged in successfully.

---

## 🧠 4. MITRE ATT&CK Mapping

- **T1110 – Brute Force** *(Attempted)*
- **T1021.001 – Remote Services: RDP** *(Attempted)*

---

## 🛡️ 5. Response

- Hardened the NSG rules to only allow RDP to specific IP ranges.

---

## 📝 6. Conclusion

There were **no signs of a successful breach**. Only valid user activity was observed. However, **one attacker IP did attempt brute-force access**, which was blocked.

---

## 📈 7. Improvements

- Enable account lockout settings on all exposed VMs.
- Periodically audit NSG rules and logon activity.
- Implement Just-In-Time (JIT) access for RDP.

---

## 📎 Attachments
- Full PDF Report (Upload separately on GitHub)
