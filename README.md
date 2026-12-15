Barman Zarei, [12/15/2026 04:30 ب.ظ]
Brokipedia

<p align="center">
  <img src="assets/logo.png" width="120" alt="Brokipedia Logo">
</p><h3 align="center">An AI-Powered Knowledge & Research Platform</h3><p align="center">
  An intelligent research platform designed to search, analyze, verify, and organize information from multiple sources.
</p><p align="center">
  <img src="https://img.shields.io/badge/Version-1.0.0-blue" />
  <img src="https://img.shields.io/badge/Platform-Cloudflare%20Workers-orange" />
  <img src="https://img.shields.io/badge/Language-TypeScript-blue" />
  <img src="https://img.shields.io/badge/AI-Powered-purple" />
</p>---

Overview

Brokipedia is an AI-powered knowledge and research platform built to make information discovery more intelligent, structured, and reliable.

Instead of simply generating answers, Brokipedia combines web research, source analysis, knowledge storage, and AI-powered reasoning to provide informative responses supported by external references.

The platform is designed around a serverless architecture using Cloudflare Workers and Cloudflare's data services.

Core Features

AI-Powered Research

- AI-generated answers.
- Automated multi-query research.
- Multi-source information retrieval.
- Source comparison and analysis.
- Quick and deep research modes.

Knowledge Management

- Persistent knowledge storage.
- Conversation history.
- User-isolated memory.
- Full-text search.
- Knowledge graph.
- Semantic caching.

Source Verification

- Source credibility analysis.
- Information freshness evaluation.
- Duplicate source detection.
- Contradiction detection.
- Fact and opinion distinction.

Authentication

- Guest access.
- Google authentication.
- Optional Eitaa integration.
- Session management.

Security

- Rate limiting.
- Content Security Policy.
- XSS protection.
- SSRF protection.
- Prompt injection defenses.
- User data isolation.

Technology Stack

Technology| Purpose
TypeScript| Core application logic
JavaScript| Runtime and interface
Cloudflare Workers| Serverless execution
Cloudflare D1| Persistent database
Cloudflare Workers AI| Embeddings and semantic processing
Cloudflare Vectorize| Vector search
Cloudflare Queues| Background jobs
Cloudflare R2| Optional source storage
Groq API| AI response generation
Vitest| Automated testing

Architecture

Brokipedia uses a modular architecture:

- "src/" — Application source code.
- "src/research/" — Research and search providers.
- "src/memory.ts" — Memory management.
- "src/knowledge.ts" — Knowledge storage and retrieval.
- "src/security.ts" — Security mechanisms.
- "src/auth.ts" — Authentication.
- "web/" — Web application interface.
- "tests/" — Automated tests.
- "migrations/" — Database migrations.
- "dist/worker.js" — Generated deployment bundle.

The application can also be bundled into a single Worker JavaScript file.

Deployment

Brokipedia is designed to run on Cloudflare Workers.

Required services:

- Cloudflare Workers
- Cloudflare D1
- Groq API

Optional integrations:

- Workers AI
- Vectorize
- Cloudflare Queues
- Cloudflare R2
- Google OAuth
- Eitaa Bot API

For detailed deployment instructions, see "README_FA.md" (README_FA.md).

Android Build Automation

Android packaging is planned as an additional distribution target.

The intended build pipeline uses:

- GitHub Actions
- Capacitor
- Android SDK
- Gradle

The goal is to automate Android APK generation through GitHub Actions without requiring a local Android development environment.

Note: Android packaging and its GitHub Actions workflow must be configured separately from the existing Cloudflare Worker deployment.

Testing

The project includes automated tests covering:

- Authentication and sessions.
- Memory isolation.
- Search functionality.
- Source verification.
- Knowledge storage.
- Semantic caching.
- Security mechanisms.
- User interface behavior.
- Background jobs.

The Persian deployment documentation records 86 passing automated tests at the time it was written. Test results should be revalidated for each release.

Configuration & Security

Sensitive credentials must be stored as C

Barman Zarei, [12/15/2026 04:30 ب.ظ]
loudflare Worker secrets.

Never commit:

- API keys.
- Authentication tokens.
- Database credentials.
- Private secrets.
- User information.

Use environment variables and platform secret management.

Roadmap

- [x] AI-powered research engine
- [x] Multi-source search architecture
- [x] Persistent knowledge storage
- [x] Conversation memory
- [x] Source verification
- [x] Cloudflare Worker deployment bundle
- [ ] Android application packaging
- [ ] Automated APK builds using GitHub Actions
- [ ] Expanded platform integrations
- [ ] Further research and knowledge improvements

Project Information

Project: Brokipedia
Version: 1.0.0
Developer: Barman Zarei
Platform: Cloudflare Workers

Copyright

Copyright © Barman Zarei.

All rights reserved unless otherwise specified.
