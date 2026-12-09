<div align="center">

  <img src="banner.png" alt="Cloud Rdx Banner" width="100%" />

  <h1>☁️ Cloud Rdx</h1>
  <h3>Self-Hosted File Storage System</h3>

  <p>
    A modern Python and Flask file-storage application featuring
    account management, file management, administrative controls,
    security features and Windows desktop applications.
  </p>

  <p>
    <a href="#-features">Features</a> •
    <a href="#-architecture">Architecture</a> •
    <a href="#-installation">Installation</a> •
    <a href="#-security">Security</a>
  </p>

  <img src="https://img.shields.io/badge/Python-3.x-blue?style=for-the-badge&logo=python" />
  <img src="https://img.shields.io/badge/Flask-Framework-black?style=for-the-badge&logo=flask" />
  <img src="https://img.shields.io/badge/Database-SQLite-003B57?style=for-the-badge&logo=sqlite" />
  <img src="https://img.shields.io/badge/Platform-Windows-0078D6?style=for-the-badge&logo=windows" />

  <br/>

  <img src="https://img.shields.io/badge/Security-Argon2-purple?style=flat-square" />
  <img src="https://img.shields.io/badge/OAuth-Google%20%7C%20GitHub-blue?style=flat-square" />
  <img src="https://img.shields.io/badge/Optional%20Scanning-ClamAV-red?style=flat-square" />
  <img src="https://img.shields.io/badge/Optional%20Cloud-Azure-0078D4?style=flat-square" />

  <br/><br/>

  <img src="https://capsule-render.vercel.app/api?type=rect&color=0:111827,50:2563EB,100:06B6D4&height=3&section=header" width="100%" />

</div>

> [!IMPORTANT]
> Cloud Rdx is application software, not a managed cloud-storage service.
> Files are stored on the application host by default.
> Review [SECURITY.md](SECURITY.md) before exposing the application to a network or using it with real data.

---

# 📑 Table of Contents

<details open>
<summary><b>Explore Documentation</b></summary>

- [Overview](#-overview)
- [Features](#-features)
- [Latest Improvements](#-latest-product-improvements)
- [Technology Stack](#-technology-stack)
- [Architecture](#-architecture)
- [Repository Structure](#-repository-structure)
- [Requirements](#-requirements)
- [Installation](#-installation)
- [Configuration](#-configuration)
- [Azure Sync Worker](#-optional-azure-sync-worker)
- [Routes and API](#-routes-and-endpoints)
- [Database and Storage](#️-database-and-file-storage)
- [Screenshots](#-screenshots)
- [Testing](#-tests)
- [Desktop Applications](#️-desktop-applications)
- [Security](#-security-and-deployment)
- [Troubleshooting](#-troubleshooting)
- [Future Improvements](#️-future-improvements)
- [Author](#-author)
- [License](#-license)

</details>

---

# ✨ Overview

**Cloud Rdx** is a self-hosted file-storage application developed using Python and Flask.

It combines account management, a browser-based file manager, storage administration, audit/security controls and optional external integrations in one application.

The application stores uploaded files on the host machine by default.

Optional integrations include:

- Google OAuth authentication.
- GitHub OAuth authentication.
- ClamAV upload scanning.
- Razorpay payment integration.
- Azure Blob Storage synchronization and backup utilities.

## 🎯 Project Highlights

| Component | Description |
|---|---|
| File Management | Upload, download, folders and recycle bin |
| User Management | Registration, authentication and profiles |
| Administration | User, role and permission management |
| Security | Argon2, CSRF, rate limiting and audit logging |
| Cloud Integration | Optional Azure Blob Storage |
| Desktop | Windows hosted client and standalone application |

---

# 🚀 Features

<table>
<tr>
<td width="50%">

## 📂 File Management

- File uploads and downloads.
- Folder creation and management.
- Bulk file downloads.
- Storage quotas.
- Recycle bin.
- Shared-link management.
- Per-user storage directories.

</td>
<td width="50%">

## 👤 Account Management

- User registration.
- Password authentication.
- Profile management.
- Password changes.
- Optional two-factor authentication.
- Google OAuth.
- GitHub OAuth.
- Account recovery guidance.

</td>
</tr>

<tr>
<td width="50%">

## 🛡️ Security Features

- Argon2 password hashing.
- CSRF protection for browser POST requests.
- Login rate limiting.
- Login lockouts.
- Session/device checks.
- Security headers.
- Audit logging.
- Optional ClamAV scanning.

</td>
<td width="50%">

## 🧑‍💼 Administration

- User management.
- Role and permission controls.
- Storage quota management.
- Payment review.
- Security alerts.
- Audit activity.
- Emergency controls.
- Dashboard analytics.

</td>
</tr>
</table>

## ☁️ Optional Integrations

| Integration | Functionality |
|---|---|
| Google OAuth | Google sign-in |
| GitHub OAuth | GitHub sign-in |
| ClamAV | Uploaded file scanning |
| Razorpay | Payment and subscription workflows |
| Azure Blob | Optional synchronization and backup |

> Optional integrations require their respective services, credentials and configuration.

---

# 🧩 Latest Product Improvements

The current application includes improvements across multiple areas.

### 🔐 Authentication

- Refined sign-in experience.
- Password visibility toggle.
- Registration guidance.
- Improved error feedback.
- Optional OAuth authentication.

### 👤 User Experience

- Profile management.
- Password changes.
- Recovery information.
- Improved file browsing.
- Bulk downloads.
- Recycle-bin support.

### 🛡️ Security Hardening

- Rate limiting.
- Login lockouts.
- Session protections.
- Audit logging.
- Security alerting.
- Security headers.

### 🧑‍💼 Administration

- Dashboard analytics.
- User management.
- Permission controls.
- Emergency controls.
- Account-level configuration.

### ☁️ Storage and Backup

- Local backup creation.
- Optional Azure Blob synchronization.
- Storage quota management.
- Per-user storage directories.

### 🖥️ Desktop Support

- Windows hosted-site desktop client.
- Standalone Windows application.
- Installer build scripts.

---

# 🛠️ Technology Stack

<div align="center">

| Technology | Purpose |
|---|---|
| Python | Backend programming |
| Flask | Web application framework |
| SQLite | Database |
| Werkzeug | Web utilities |
| Authlib | OAuth authentication |
| Argon2 | Password hashing |
| Cryptography | Cryptographic operations |
| Python-dotenv | Environment configuration |
| pywebview | Windows desktop interface |
| PyInstaller | Desktop packaging |
| Razorpay SDK | Optional payment integration |
| ClamAV | Optional file scanning |
| Azure SDK | Optional cloud storage |
| unittest | Automated testing |

</div>

---

# 🏗️ Architecture

The main Flask application is `app.py`.

It handles browser routes, JSON endpoints, authentication, policy checks and SQLite initialization.

`cloud_security_services.py` contains optional ClamAV and Azure storage operations.

`automation_worker.py` is a separate process for polling due local-to-Azure synchronization jobs.

## System Architecture Diagram

```mermaid
flowchart TD
    A[User / Administrator] --> B[Browser Interface]
    B --> C[Flask Application]
    C --> D[Authentication and Authorization]

    D --> E[(SQLite Database)]
    D --> F[Local File Storage]

    C --> G[Security Services]
    G --> H[Optional ClamAV]

    C --> I[Optional OAuth]
    C --> J[Optional Razorpay]

    K[Azure Sync Worker] --> L[Azure Blob Storage]

    C --> M[Local Backup Utilities]
    M --> F
