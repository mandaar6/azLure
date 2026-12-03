# Setting up a SIEM in Microsoft Azure (Sentinel) with a Honeypot

## 📖 Project Overview

This project demonstrates the implementation of a **Security Information and Event Management (SIEM)** system using **Microsoft Azure Sentinel**. The setup includes deploying a **honeypot server** in Azure, intentionally exposing it to the internet to attract and log malicious login attempts. The collected data is then processed, enriched with geolocation information, and visualized in Azure Sentinel to track global attack patterns in real-time.

\---

## 🎯 Objectives

* Deploy and configure **Microsoft Azure Sentinel** as a cloud-native SIEM solution.
* Set up a **Windows 10 honeypot VM** in Azure with open RDP ports to attract attackers.
* Collect and analyze **failed RDP login attempts** from around the world.
* Use **Log Analytics Workspace** to ingest and parse custom log data.
* Extract and map **geolocation data** (latitude, longitude, country) from attacker IPs.
* Visualize attack patterns using **Azure Sentinel workbooks and maps**.

\---

## 🛠️ Technologies Used

* **Microsoft Azure Sentinel**
* **Azure Virtual Machines (Windows 10)**
* **Azure Log Analytics Workspace**
* **Microsoft Defender for Cloud**
* **Custom PowerShell Scripts**
* **IP Geolocation API** (ipgeolocation.io)
* **Event Viewer \& Windows Security Logs**
* **Remote Desktop Protocol (RDP)**

\---

## 📋 Implementation Steps

### 1\. Create a Virtual Machine (Honeypot)

* Provision a **Windows 10 VM** in Azure.
* Configure **inbound security rules** to allow RDP (port 3389) from any source.
* Disable **Windows Firewall** on the VM to ensure it attracts more attacks.

### 2\. Set Up Log Analytics Workspace

* Create a **Log Analytics Workspace** to collect and store logs.
* Connect the VM to the workspace to start ingesting security events.

### 3\. Enable Microsoft Defender for Cloud Data Collection

* Navigate to **Microsoft Defender for Cloud** → **Environment Settings**.
* Under **Data Collection**, select **"All Events"** to capture full security logs.

### 4\. Deploy Azure Sentinel

* Add **Microsoft Sentinel** to the Log Analytics workspace.
* Use Sentinel to create **analytics rules**, **workbooks**, and **dashboards**.

### 5\. Simulate and Capture Attack Data

* Use **Remote Desktop** to attempt failed logins to the VM.
* Observe **Event ID 4625** (failed logon) in **Event Viewer**.
* Extract **source IP addresses** from the security logs.

### 6\. Create Custom Logs with Geolocation

* Use a **PowerShell script** to:

  * Continuously parse Windows security logs.
  * Extract IPs from failed RDP attempts.
  * Use **ipgeolocation.io API** to get geolocation data (country, state, coordinates).
  * Write enriched logs to a custom file: `C:\\\\ProgramData\\\\failed\\\_rdp.log`.

### 7\. Ingest Custom Logs into Log Analytics

* Upload the custom log file to **Log Analytics**.
* Define **custom fields** for:

  * `latitude`
  * `longitude`
  * `destinationhost`
  * `username`
  * `sourcehost`
  * `state`
  * `country`
  * `label`
  * `timestamp`

### 8\. Visualize Attacks in Azure Sentinel

* Create a **workbook** in Azure Sentinel.
* Use a **map visualization** to plot attack locations.
* Configure:

  * **Location Info**: `country\\\_CF`
  * **Size By**: `latitude\\\_CF`
  * **Color By**: `latitude\\\_CF` (Green to Red gradient)

\---

## 📊 Results and Visualizations

* The map displayed **real-time attack attempts** from countries like:

  * Netherlands
  * United States
  * Turkey
  * India
  * Brazil
  * Russia
* Over **12 hours**, the honeypot recorded **thousands of failed login attempts** from around the world.

\---

## 🧩 Sample Log Entry

```
latitude:47.91542,longitude:-120.60306,destinationhost:samplehost,username:fakeuser,sourcehost:24.16.97.222,state:Washington,country:United States,label:United States - 24.16.97.222,timestamp:2021-10-26 03:28:29
```

\---

## 🔧 Script Used for Log Parsing and Geolocation

```powershell
# PowerShell script to parse failed RDP events and get geolocation data
# Run continuously to monitor and log attacks

$API\\\_KEY = "your\\\_ipgeolocation\\\_api\\\_key"
$LOG\\\_PATH = "C:\\\\ProgramData\\\\failed\\\_rdp.log"

while ($true) {
    $events = Get-WinEvent -FilterHashtable @{LogName='Security'; ID=4625} -MaxEvents 10
    foreach ($event in $events) {
        $ip = ($event.Message -split "Source Network Address:")\\\[1] -split "\\\\s" | Select-Object -First 1
        if ($ip -and $ip -ne "-") {
            $geo = Invoke-RestMethod "https://api.ipgeolocation.io/ipgeo?apiKey=$API\\\_KEY\\\&ip=$ip"
            $logEntry = "latitude:$($geo.latitude),longitude:$($geo.longitude),destinationhost:$($env:COMPUTERNAME),username:$($event.Properties\\\[5].Value),sourcehost:$ip,state:$($geo.state\\\_prov),country:$($geo.country\\\_name),label:$($geo.country\\\_name) - $ip,timestamp:$($event.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss'))"
            Add-Content -Path $LOG\\\_PATH -Value $logEntry
        }
    }
    Start-Sleep -Seconds 30
}
```



## ✅ Challenges \& Solutions

|Challenge|Solution|
|-|-|
|Complex log parsing|Used PowerShell to extract and transform Windows security logs|
|Geolocation lookup|Integrated with ipgeolocation.io API|
|Custom log ingestion|Used Log Analytics custom log ingestion with field extraction|
|Real-time visualization|Built Azure Sentinel workbook with map visualization|

\---

## 🚀 Future Enhancements

* Integrate with **SOAR platforms** for automated incident response.
* Add **more data sources** like firewall logs, DNS queries, etc.
* Implement **machine learning** for anomaly detection.
* Extend to **multi-cloud environments** (AWS, GCP).

\---

## 📚 References

* [Microsoft Azure Sentinel Documentation](https://docs.microsoft.com/en-us/azure/sentinel/)
* [Azure Log Analytics Workspace](https://docs.microsoft.com/en-us/azure/azure-monitor/logs/log-analytics-workspace-overview)
* [IP Geolocation API](https://ipgeolocation.io/)
* [Dion Alexander's Medium Article](https://medium.com/@dionalexander/setup-a-siem-in-microsoft-azure-sentinel-8b053f158b9f)

\---

## 👨‍💻 Authors

* Mandaar Rao

\---

## 📄 License

This project is for educational purposes. Use responsibly and in compliance with Azure terms and conditions.

\---

### 📌 Note

This README is based on the original project report and the referenced Medium article by Dion Alexander. All screenshots and logs are for illustrative purposes.

