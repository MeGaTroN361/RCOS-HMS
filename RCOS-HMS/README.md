# Commuone HMS

Standalone hotel management and operations application built with Python's standard library, SQLite, and a browser UI. It is independent of Joget DX and uses no pip dependencies.

## Start

Run `python server.py` from this folder and open `http://127.0.0.1:8001`. The app stores data in `hms.db` and initializes demo hotel records when the database is first created. Port 8001 is the default because port 8000 is occupied on this machine. Set `HMS_PORT` to use another free port. Stop the server with `Ctrl+C`.

## Live application areas

- Overview: property occupancy, arrivals, departures, revenue, room status, and housekeeping priorities
- Reservations: reservation search, status views, room availability, date validation, check-in, check-out, and cancellation
- Rooms and housekeeping: live room inventory, filters, task ownership and progression, inspections, arrival priority, workload, maintenance handoff, and queued offline updates
- Guest experience: room-linked request intake (`/guest.html?room=204`), custom department routing, staff assignment scoped to active department members with on-shift/workload suggestions, synchronized housekeeping and engineering work, resolution time, provider-backed messages, feedback, and conversation history
- Finance: folio ledger, revenue series, ADR, RevPAR, outstanding balance estimate, charge posting, and payment records
- Engineering: ticket queue and transitions, vendor directory, asset register, SLA details
- Team: staff directory and shift roster
- Operations intelligence: live arrival/readiness and service-delay signals, workload/skill-aware task suggestions, what-if room planning, consent-based guest preferences with withdrawal, and measured resource baselines/actuals
- Reports: date-based backend summaries, operational rollups, full JSON export, downloadable SQLite backup, and a browsable API schema at `/api/schema`

The browser reads and writes through JSON endpoints under `/api/`. State is stored in SQLite and the backend writes an application audit trail. Sample property and guest data is fictional.

## Deployment notes

This is a local, single-property prototype. Staff authentication and role enforcement are implemented. SMS, WhatsApp, Razorpay checkout, and meter ingestion adapters are implemented but require provider credentials and device configuration before external delivery or collection. Multi-property tenancy and full production deployment hardening are not included. Assignment advice is a transparent workload rule and must be reviewed by a supervisor. The guest request page is designed to be linked by a room QR code; create/print QR codes using the hotel's preferred QR tool with a room-specific URL such as `/guest.html?room=204`. The audit log is not tamper-proof.

## Staff access and provider integrations

The hotel UI now requires staff authentication. On the first server start, copy the one-time administrator setup token printed in the server console into the setup screen, then create an admin password with at least 12 characters. The admin can add staff application accounts from **Team & shifts**, assign `manager`, `front_desk`, `housekeeping`, `engineering`, or `finance` roles, and disable or re-enable accounts. Passwords are PBKDF2-HMAC-SHA256 hashes; sessions use HttpOnly, SameSite cookies and expire after eight hours. Sessions are kept in server memory and end when the server restarts.

API permissions are checked by the backend. The guest QR request page remains public and only accepts guest-request submissions; its writes cannot access staff APIs. Keep the server bound to localhost behind a TLS reverse proxy for remote staff/guest access. Set `HMS_COOKIE_SECURE=1` when HTTPS terminates at that proxy. This prototype does not yet provide multi-instance session storage, login throttling, password reset, or production deployment hardening.

Copy `.env.example` values into the server process environment; the app does not read `.env` files automatically and never stores provider secrets in SQLite. Provider credentials are not supplied with this code, so integrations remain inactive until configured.

- **SMS:** set `TWILIO_ACCOUNT_SID`, `TWILIO_AUTH_TOKEN`, and `TWILIO_FROM_NUMBER`. The guest message form requires the recipient phone in international format unless the guest profile already has a phone number.
- **WhatsApp:** set `WHATSAPP_TOKEN` and `WHATSAPP_PHONE_NUMBER_ID` for Meta WhatsApp Cloud API. Template-message rules for business-initiated conversations still apply at the provider.
- **Payments:** set `RAZORPAY_KEY_ID` and `RAZORPAY_KEY_SECRET`. Use Razorpay test credentials first. The payment modal can create an order, open Checkout, and records a payment only after the checkout signature verifies. Configure the Razorpay webhook URL as `https://<your-hms-host>/api/webhooks/razorpay`, subscribe to `payment.captured` and `payment.failed`, and set `RAZORPAY_WEBHOOK_SECRET` to the webhook secret shown in Razorpay. Card details are handled by Razorpay Checkout, not this app.
- **Automatic energy readings:** provision a long random `HMS_METER_TOKEN` and send readings to `POST /api/integrations/meter` with `Authorization: Bearer <token>`. JSON: `{"external_id":"meter-7:2026-12-07T10:00:00Z","resource":"Electricity","quantity":123.4,"unit":"kWh","recorded_at":"2026-12-07T10:00:00Z","room_number":"","cost":0,"note":"main meter"}`. `external_id` is an idempotency key; repeated submissions will not duplicate a reading.
- Set `HMS_INTEGRATION_MODE=mock` to simulate SMS and WhatsApp for development without sending anything. This does not mock payment checkout or readings; those have separate test credentials and bearer tokens.

The **Team & shifts → Provider connections** panel shows whether required environment values are present. It never displays secret values. Restart the server after changing environment settings.
