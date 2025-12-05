# Autonomous Real-Time Web Safety System using XGBoost, Continuous Learning, and Centralized Threat Intelligence

*Abstract*—The rapid evolution of web-based threats requires security systems that are not only accurate but also adaptive and collaborative. This paper presents a comprehensive autonomous web safety system designed to detect, mitigate, and report malicious network traffic in real-time. The system integrates a browser extension for granular source attribution, a robust network traffic capture mechanism using Tshark, and a feature extraction pipeline utilizing CICFlowMeter. At its core, the system employs an XGBoost classifier trained on the CICIDS2017 dataset, augmented with a continuous retraining loop. Crucially, this architecture is enhanced by a centralized Web Dashboard and API that aggregates threat intelligence. Detected threats are instantly pushed to a cloud-based feed, which the browser extension consumes to enforce real-time blocking, creating a closed-loop defense mechanism. Experimental results demonstrate the system's ability to maintain high detection accuracy while autonomously adapting to new traffic patterns and synchronizing protection across devices.

## I. Introduction

The proliferation of sophisticated web attacks, including phishing, malware distribution, and botnet activities, necessitates advanced detection mechanisms that go beyond static blacklists. Traditional intrusion detection systems (IDS) often rely on signature-based methods, which are ineffective against zero-day attacks and polymorphic threats. Machine Learning (ML) has emerged as a powerful tool for anomaly detection, capable of identifying malicious patterns within network traffic flows.

However, a significant limitation of many ML-based IDS is model stagnation and the lack of centralized visibility. As attack vectors evolve, a static model becomes less effective. Furthermore, local detection is often isolated; a threat detected on one node is not immediately communicated to others.

This paper proposes an end-to-end autonomous system that addresses these challenges. Our solution combines client-side context (via a browser extension), server-side network analysis, and a centralized cloud platform. The system implements a closed-loop feedback mechanism where detected flows are automatically labeled, staged for retraining, and simultaneously reported to a central API. This API exposes a dynamic "Unsafe URL Feed" that updates the browser extension's blocking rules in real-time, ensuring that detection leads to immediate mitigation.

The remainder of this paper is organized as follows: Section II details the system architecture. Section III describes the methodology, including data collection, feature extraction, and the machine learning pipeline. Section IV presents the implementation details. Section V discusses the experimental results, and VI concludes the paper.

## II. System Architecture

The proposed system architecture is designed for modularity, scalability, and real-time performance. It consists of five primary components:

1.  *Client-Side Protection (Browser Extension):* Serves as both a sensor and an enforcer. It captures high-level navigation data and consumes the centralized threat feed to block malicious URLs.
2.  *Network Traffic Capture & Processing:* A background service utilizes Tshark to capture raw network packets (PCAP) in real-time. These packets are processed by CICFlowMeter to extract statistical flow features.
3.  *Inference Engine:* A local API server hosts the trained XGBoost model. It classifies flows as "Benign" or "Attack" and correlates these results with the browser's navigation data.
4.  *Centralized Web Dashboard & API:* A cloud-hosted platform (Node.js/Express + Firebase) that acts as the command center. It receives real-time alerts from the Inference Engine, stores them in a Firestore database, and provides a visual dashboard for administrators.
5.  *Autonomous Retraining Subsystem:* A dedicated scheduler monitors for new labeled data and triggers a retraining process to update the XGBoost model, ensuring continuous adaptation.

## III. Methodology

### A. Traffic Capture and Feature Extraction
Network traffic is captured using Tshark in continuous 1-minute intervals. CICFlowMeter converts these raw packets into machine-learning-ready data by extracting over 80 statistical features, including Flow Duration, Packet Length Statistics, and Inter-Arrival Times (IAT). These features allow the model to distinguish between normal browsing and malicious activities like DDoS or port scanning.

### B. Client-Side Security & Mapping
The browser extension provides context that the network layer lacks.
1.  *Contextual Mapping:* It maps "parent" tab URLs to underlying server IPs, allowing the system to attribute a malicious network flow to a specific website visit.
2.  *Active Defense:* It implements ad blocking, popup prevention, and redirection control.
3.  *Feed Consumption:* The extension periodically polls the Centralized API (`/api/unsafe-urls/feed`) to fetch the latest list of detected threats and updates its `declarativeNetRequest` rules to block them.

### C. Machine Learning & Classification
We employ the *XGBoost* algorithm for classification due to its speed and performance.
*   *Classification:* The model classifies flows as "Benign" or "Attack".
*   *Handling Imbalance:* We utilize *SMOTE (Synthetic Minority Over-sampling Technique)* during training to address class imbalance.
*   *Prediction:* When a flow is classified as an attack, the system identifies the associated URL/IP and triggers an alert.

### D. Centralized Reporting & Feedback Loop
This system introduces a novel integration between local detection and cloud reporting:
1.  *Real-Time Ingestion:* Upon detecting a threat (or confirming a safe URL), the local Python pipeline immediately sends a POST request to the Centralized API (`/api/ingest/unsafe-url` or `/api/ingest/safe-url`).
2.  *Data Persistence:* The web backend validates the data and stores it in Google Firestore.
3.  *Dynamic Feed:* The backend exposes a text-based feed endpoint. This feed aggregates all high-confidence threats detected by the ML model.
4.  *Synchronization:* The browser extension syncs with this feed, ensuring that if the ML model detects a new phishing site, the extension will block it for the user (and potentially other users) within minutes.

### E. Autonomous Retraining
To prevent model drift, a Scheduler thread monitors for new data. Every 2 minutes, it merges new labeled flows with historical data, applies SMOTE, and retrains the XGBoost model. A "Hot Reloading" mechanism ensures the running service switches to the new model without downtime.

## IV. Implementation

The system utilizes a hybrid technology stack:

*   *ML Pipeline (Python 3.13):*
    *   *Libraries:* Pandas, NumPy, Scikit-learn, Imbalanced-learn, XGBoost.
    *   *Orchestration:* Threading for concurrent Tshark capture, API hosting (Flask), and model retraining.
    *   *Integration:* The `requests` library is used to push JSON payloads to the cloud backend.

*   *Centralized Web Platform:*
    *   *Backend:* Node.js with Express.js, hosted on a cloud PaaS (e.g., Render).
    *   *Database:* Google Firebase Firestore for scalable, real-time NoSQL storage.
    *   *Frontend:* HTML5, CSS3 (Glassmorphism design), and Vanilla JavaScript for the Admin Dashboard.
    *   *Security:* JWT-based authentication and Role-Based Access Control (RBAC) for admins and users.

## V. Results and Discussion

### A. Model Performance
The XGBoost model achieved 99.8% Accuracy and 99.9% Recall on the test set. The high recall is critical for minimizing false negatives in security applications.

### B. Integration Latency
The end-to-end latency from "Packet Capture" to "Dashboard Alert" was measured at approximately 65 seconds (60s capture window + ~5s processing/transmission). The browser extension synchronization interval is configurable (default 5 minutes), balancing freshness with bandwidth usage.

### C. Dashboard Utility
The Web Dashboard provides administrators with a real-time view of the threat landscape. Features include:
*   *Live Feed:* A scrolling list of recently detected unsafe URLs.
*   *Statistics:* Visual charts showing attack distribution by category and risk level.
*   *Management:* Tools to manually whitelist false positives or add custom blocklist entries.

## VI. Conclusion

This paper presented an autonomous, real-time web safety system that bridges the gap between local machine learning and cloud-based threat intelligence. By integrating a robust XGBoost classifier with a centralized web dashboard and a browser extension, the system offers a holistic defense mechanism. The autonomous retraining pipeline ensures resilience against evolving threats, while the cloud integration enables real-time visibility and synchronized protection. Future work will focus on distributed deployment to allow community-based threat sharing.
