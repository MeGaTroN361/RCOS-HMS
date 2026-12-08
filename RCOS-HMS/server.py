"""Local HMS application server backed by SQLite."""
from __future__ import annotations

import json
import hashlib
import hmac
import mimetypes
import os
import secrets
import sqlite3
import time
import base64
import urllib.parse
import urllib.request
import urllib.error
from datetime import date, datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlparse

BASE = Path(__file__).resolve().parent
DB_PATH = Path(os.environ.get("HMS_DB_PATH", str(BASE / "hms.db"))).resolve()
HOST = "127.0.0.1"
PORT = int(os.environ.get("HMS_PORT", "8001"))
SESSIONS: dict[str, tuple[dict, float]] = {}
FAILED_LOGINS: dict[str, list[float]] = {}
SESSION_TTL = 8 *  60 * 60
ROLES = ("admin", "manager", "front_desk", "housekeeping", "engineering", "finance")
ROLE_PREFIXES = {
    "admin": ("/api/",), "manager": ("/api/",),
    "front_desk": ("/api/dashboard", "/api/intelligence", "/api/reservations", "/api/rooms", "/api/housekeeping", "/api/requests", "/api/tickets", "/api/staff", "/api/shifts", "/api/guests", "/api/messages", "/api/feedback", "/api/preferences", "/api/resources", "/api/finance", "/api/ledger", "/api/reports", "/api/schema", "/api/integrations/status", "/api/auth/"),
    "housekeeping": ("/api/dashboard", "/api/rooms", "/api/housekeeping", "/api/requests", "/api/inspections", "/api/staff", "/api/shifts", "/api/intelligence", "/api/resources", "/api/schema", "/api/integrations/status", "/api/auth/"),
    "engineering": ("/api/dashboard", "/api/rooms", "/api/tickets", "/api/vendors", "/api/assets", "/api/staff", "/api/shifts", "/api/intelligence", "/api/resources", "/api/schema", "/api/integrations/status", "/api/auth/"),
    "finance": ("/api/dashboard", "/api/finance", "/api/ledger", "/api/payments", "/api/reports", "/api/export", "/api/backup", "/api/settings", "/api/schema", "/api/integrations/status", "/api/auth/"),
}

def password_hash(password: str, salt: bytes | None = None) -> tuple[str, str]:
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 310000)
    return base64.b64encode(salt).decode(), base64.b64encode(digest).decode()

def integration_status() -> dict:
    return {"messaging": {"sms": bool(os.getenv("TWILIO_ACCOUNT_SID") and os.getenv("TWILIO_AUTH_TOKEN") and os.getenv("TWILIO_FROM_NUMBER")), "whatsapp": bool(os.getenv("WHATSAPP_TOKEN") and os.getenv("WHATSAPP_PHONE_NUMBER_ID"))},
            "payments": bool(os.getenv("RAZORPAY_KEY_ID") and os.getenv("RAZORPAY_KEY_SECRET")), "meter_ingestion": bool(os.getenv("HMS_METER_TOKEN")),
            "mode": os.getenv("HMS_INTEGRATION_MODE", "live")}

def provider_send(channel: str, recipient: str, message: str) -> tuple[str, str]:
    mode = os.getenv("HMS_INTEGRATION_MODE", "live").lower()
    if mode == "mock": return "Simulated", "mock"
    if channel == "SMS":
        sid, token, sender = os.getenv("TWILIO_ACCOUNT_SID"), os.getenv("TWILIO_AUTH_TOKEN"), os.getenv("TWILIO_FROM_NUMBER")
        if not (sid and token and sender): raise ValueError("SMS provider is not configured (Twilio credentials missing)")
        url = f"https://api.twilio.com/2010-04-01/Accounts/{sid}/Messages.json"
        body = urllib.parse.urlencode({"To": recipient, "From": sender, "Body": message}).encode()
        auth = base64.b64encode(f"{sid}:{token}".encode()).decode()
    elif channel == "WhatsApp":
        token, phone_id = os.getenv("WHATSAPP_TOKEN"), os.getenv("WHATSAPP_PHONE_NUMBER_ID")
        if not (token and phone_id): raise ValueError("WhatsApp provider is not configured (Meta credentials missing)")
        version = os.getenv("META_GRAPH_VERSION", "v23.0")
        url = f"https://graph.facebook.com/{version}/{phone_id}/messages"
        body = json.dumps({"messaging_product":"whatsapp", "to":recipient, "type":"text", "text":{"body":message}}).encode()
        auth = None
    else:
        return "Queued", "local"
    headers = {"Content-Type":"application/x-www-form-urlencoded" if channel == "SMS" else "application/json"}
    if auth: headers["Authorization"] = "Basic " + auth
    else: headers["Authorization"] = "Bearer " + token
    request = urllib.request.Request(url, data=body, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(request, timeout=15) as response: result = json.loads(response.read() or b"{}")
    except urllib.error.HTTPError as exc:
        raise ValueError(f"{channel} provider rejected the message ({exc.code})") from exc
    except urllib.error.URLError as exc:
        raise ValueError(f"Could not reach the {channel} provider") from exc
    ref = result.get("sid") or (result.get("messages") or [{}])[0].get("id", "")
    return "Sent", ref


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")

def department_matches(request_department: str, staff_department: str) -> bool:
    def key(value: str) -> str:
        text = "".join(ch for ch in value.casefold() if ch.isalnum())
        aliases = {
            "frontdesk": ("frontdesk", "frontoffice", "reception"),
            "housekeeping": ("housekeeping",), "concierge": ("concierge", "guestrelations"),
            "engineering": ("engineering", "maintenance", "facilities"),
            "restaurant": ("restaurant", "foodbeverage", "fandb", "fb"),
        }
        for canonical, names in aliases.items():
            if any(text.startswith(name) for name in names): return canonical
        return text
    requested, assigned = key(request_department), key(staff_department)
    return bool(requested and requested == assigned)


def connect() -> sqlite3.Connection:
    db = sqlite3.connect(DB_PATH)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys = ON")
    return db


def initialize() -> None:
    with connect() as db:
        db.executescript("""
        CREATE TABLE IF NOT EXISTS reservations (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          guest_name TEXT NOT NULL,
          email TEXT NOT NULL DEFAULT '',
          room_number TEXT NOT NULL DEFAULT '',
          room_type TEXT NOT NULL,
          status TEXT NOT NULL DEFAULT 'Expected',
          arrival_time TEXT NOT NULL DEFAULT 'To confirm',
          channel TEXT NOT NULL DEFAULT 'Direct',
          stay TEXT NOT NULL DEFAULT '',
          amount INTEGER NOT NULL DEFAULT 0,
          initials TEXT NOT NULL DEFAULT '',
          color TEXT NOT NULL DEFAULT 'av-green',
          created_at TEXT NOT NULL,
          arrival_date TEXT,
          departure_date TEXT,
          adults INTEGER NOT NULL DEFAULT 1,
          children INTEGER NOT NULL DEFAULT 0,
          preferences TEXT NOT NULL DEFAULT '',
          updated_at TEXT,
          cancelled_at TEXT
        );
        CREATE TABLE IF NOT EXISTS guest_requests (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          guest_name TEXT NOT NULL,
          room_number TEXT NOT NULL DEFAULT '',
          title TEXT NOT NULL,
          detail TEXT NOT NULL DEFAULT '',
          department TEXT NOT NULL DEFAULT 'Front desk',
          priority TEXT NOT NULL DEFAULT 'Normal',
          status TEXT NOT NULL DEFAULT 'Open',
          initials TEXT NOT NULL DEFAULT '',
          color TEXT NOT NULL DEFAULT 'av-green',
          created_at TEXT NOT NULL,
          resolved_at TEXT,
          assignee TEXT NOT NULL DEFAULT '',
          channel TEXT NOT NULL DEFAULT 'Front desk',
          response_minutes INTEGER,
          housekeeping_task_id INTEGER
        );
        CREATE TABLE IF NOT EXISTS engineering_tickets (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          ticket_code TEXT NOT NULL UNIQUE,
          title TEXT NOT NULL,
          location TEXT NOT NULL DEFAULT '',
          detail TEXT NOT NULL DEFAULT '',
          department TEXT NOT NULL DEFAULT 'Facilities',
          vendor TEXT NOT NULL DEFAULT 'Unassigned',
          priority TEXT NOT NULL DEFAULT 'Normal',
          status TEXT NOT NULL DEFAULT 'In progress',
          deadline TEXT NOT NULL DEFAULT 'SLA starts on assignment',
          created_at TEXT NOT NULL,
          resolved_at TEXT,
          housekeeping_task_id INTEGER,
          asset_id INTEGER,
          assigned_to TEXT NOT NULL DEFAULT '',
          guest_request_id INTEGER
        );
        CREATE TABLE IF NOT EXISTS folio_entries (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          entry_code TEXT NOT NULL UNIQUE,
          guest_room TEXT NOT NULL,
          charge_type TEXT NOT NULL,
          posted_by TEXT NOT NULL,
          amount INTEGER NOT NULL,
          description TEXT NOT NULL DEFAULT '',
          created_at TEXT NOT NULL,
          reversal_of INTEGER,
          reservation_id INTEGER,
          category TEXT NOT NULL DEFAULT 'Room'
        );
        CREATE TABLE IF NOT EXISTS housekeeping_tasks (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          room_number TEXT NOT NULL,
          task_type TEXT NOT NULL,
          assignee TEXT NOT NULL DEFAULT '',
          due_time TEXT NOT NULL DEFAULT '',
          priority TEXT NOT NULL DEFAULT 'Normal',
          notes TEXT NOT NULL DEFAULT '',
          status TEXT NOT NULL DEFAULT 'Pending',
          updated_at TEXT,
          created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS rooms (
          room_number TEXT PRIMARY KEY,
          floor INTEGER NOT NULL,
          room_type TEXT NOT NULL,
          status TEXT NOT NULL DEFAULT 'ready',
          guest_name TEXT NOT NULL DEFAULT '',
          next_arrival TEXT NOT NULL DEFAULT '',
          updated_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS room_inspections (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          task_id INTEGER NOT NULL,
          room_number TEXT NOT NULL,
          inspector TEXT NOT NULL,
          result TEXT NOT NULL,
          checklist_json TEXT NOT NULL,
          notes TEXT NOT NULL DEFAULT '',
          created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS team_shifts (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          staff_name TEXT NOT NULL,
          department TEXT NOT NULL,
          start_time TEXT NOT NULL,
          end_time TEXT NOT NULL,
          created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS staff (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          name TEXT NOT NULL,
          department TEXT NOT NULL,
          role TEXT NOT NULL DEFAULT '',
          phone TEXT NOT NULL DEFAULT '',
          email TEXT NOT NULL DEFAULT '',
          active INTEGER NOT NULL DEFAULT 1,
          created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS guest_profiles (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          name TEXT NOT NULL,
          email TEXT NOT NULL DEFAULT '',
          phone TEXT NOT NULL DEFAULT '',
          language TEXT NOT NULL DEFAULT 'English',
          preferences TEXT NOT NULL DEFAULT '',
          created_at TEXT NOT NULL,
          UNIQUE(email)
        );
        CREATE TABLE IF NOT EXISTS guest_messages (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          guest_name TEXT NOT NULL,
          room_number TEXT NOT NULL DEFAULT '',
          channel TEXT NOT NULL DEFAULT 'Front desk',
          direction TEXT NOT NULL DEFAULT 'Inbound',
          message TEXT NOT NULL,
          status TEXT NOT NULL DEFAULT 'Unread',
          created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS guest_feedback (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          guest_name TEXT NOT NULL,
          room_number TEXT NOT NULL DEFAULT '',
          rating INTEGER NOT NULL,
          comment TEXT NOT NULL DEFAULT '',
          source TEXT NOT NULL DEFAULT 'In stay',
          created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS payments (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          guest_room TEXT NOT NULL,
          method TEXT NOT NULL,
          amount INTEGER NOT NULL,
          status TEXT NOT NULL DEFAULT 'Captured',
          reference TEXT NOT NULL DEFAULT '',
          created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS vendors (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          name TEXT NOT NULL UNIQUE,
          category TEXT NOT NULL DEFAULT 'General',
          contact TEXT NOT NULL DEFAULT '',
          phone TEXT NOT NULL DEFAULT '',
          sla_hours INTEGER NOT NULL DEFAULT 24,
          status TEXT NOT NULL DEFAULT 'Active',
          created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS assets (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          name TEXT NOT NULL,
          category TEXT NOT NULL DEFAULT 'Facilities',
          location TEXT NOT NULL DEFAULT '',
          vendor_id INTEGER,
          serial_number TEXT NOT NULL DEFAULT '',
          status TEXT NOT NULL DEFAULT 'Operational',
          last_service TEXT NOT NULL DEFAULT '',
          next_service TEXT NOT NULL DEFAULT '',
          created_at TEXT NOT NULL,
          FOREIGN KEY(vendor_id) REFERENCES vendors(id)
        );
        CREATE TABLE IF NOT EXISTS property_settings (
          id INTEGER PRIMARY KEY CHECK(id=1),
          property_name TEXT NOT NULL,
          currency TEXT NOT NULL DEFAULT 'INR',
          timezone TEXT NOT NULL DEFAULT 'Asia/Kolkata',
          tax_percent REAL NOT NULL DEFAULT 12,
          updated_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS audit_log (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          actor TEXT NOT NULL,
          action TEXT NOT NULL,
          entity_type TEXT NOT NULL,
          entity_id INTEGER NOT NULL,
          details TEXT NOT NULL DEFAULT '',
          created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS resource_readings (
          id INTEGER PRIMARY KEY AUTOINCREMENT, room_number TEXT NOT NULL DEFAULT '',
          resource TEXT NOT NULL, reading_type TEXT NOT NULL DEFAULT 'actual', quantity REAL NOT NULL, unit TEXT NOT NULL,
          cost REAL NOT NULL DEFAULT 0, recorded_at TEXT NOT NULL, note TEXT NOT NULL DEFAULT '', external_id TEXT UNIQUE
        );
        CREATE TABLE IF NOT EXISTS app_users (
          id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL UNIQUE, name TEXT NOT NULL,
          role TEXT NOT NULL, salt TEXT NOT NULL, password_hash TEXT NOT NULL,
          active INTEGER NOT NULL DEFAULT 1, created_at TEXT NOT NULL, staff_id INTEGER
        );
        CREATE TABLE IF NOT EXISTS payment_orders (
          id INTEGER PRIMARY KEY AUTOINCREMENT, guest_room TEXT NOT NULL, amount INTEGER NOT NULL,
          currency TEXT NOT NULL, provider_order_id TEXT UNIQUE, provider_payment_id TEXT UNIQUE,
          status TEXT NOT NULL DEFAULT 'Pending', created_at TEXT NOT NULL
        );
        """)
        user_columns = {r[1] for r in db.execute("PRAGMA table_info(app_users)")}
        if "staff_id" not in user_columns:
            db.execute("ALTER TABLE app_users ADD COLUMN staff_id INTEGER")
        task_columns = {r[1] for r in db.execute("PRAGMA table_info(housekeeping_tasks)")}
        for column, definition in (("priority", "TEXT NOT NULL DEFAULT 'Normal'"), ("notes", "TEXT NOT NULL DEFAULT ''"), ("updated_at", "TEXT")):
            if column not in task_columns:
                db.execute(f"ALTER TABLE housekeeping_tasks ADD COLUMN {column} {definition}")
        ticket_columns = {r[1] for r in db.execute("PRAGMA table_info(engineering_tickets)")}
        migrations = {
          "reservations": {"arrival_date":"TEXT", "departure_date":"TEXT", "adults":"INTEGER NOT NULL DEFAULT 1", "children":"INTEGER NOT NULL DEFAULT 0", "preferences":"TEXT NOT NULL DEFAULT ''", "updated_at":"TEXT", "cancelled_at":"TEXT"},
          "guest_requests": {"assignee":"TEXT NOT NULL DEFAULT ''", "channel":"TEXT NOT NULL DEFAULT 'Front desk'", "response_minutes":"INTEGER", "housekeeping_task_id":"INTEGER"},
          "engineering_tickets": {"housekeeping_task_id":"INTEGER", "asset_id":"INTEGER", "assigned_to":"TEXT NOT NULL DEFAULT ''", "guest_request_id":"INTEGER"},
          "folio_entries": {"reversal_of":"INTEGER", "reservation_id":"INTEGER", "category":"TEXT NOT NULL DEFAULT 'Room'"},
        }
        for table, columns in migrations.items():
            existing = {r[1] for r in db.execute(f"PRAGMA table_info({table})")}
            for column, definition in columns.items():
                if column not in existing:
                    db.execute(f"ALTER TABLE {table} ADD COLUMN {column} {definition}")
        for table, column, definition in (
            ("staff", "skills", "TEXT NOT NULL DEFAULT ''"),
            ("guest_profiles", "preferences_consent", "INTEGER NOT NULL DEFAULT 0"),
            ("guest_profiles", "accessible_room", "INTEGER NOT NULL DEFAULT 0"),
            ("guest_profiles", "consent_updated_at", "TEXT"),
        ):
            existing = {r[1] for r in db.execute(f"PRAGMA table_info({table})")}
            if column not in existing:
                db.execute(f"ALTER TABLE {table} ADD COLUMN {column} {definition}")
        db.execute("""UPDATE guest_requests SET housekeeping_task_id=(
          SELECT t.id FROM housekeeping_tasks t WHERE t.room_number=guest_requests.room_number
            AND t.task_type='Guest request: ' || guest_requests.title
            AND NOT EXISTS(SELECT 1 FROM guest_requests linked WHERE linked.housekeeping_task_id=t.id)
          ORDER BY t.id DESC LIMIT 1)
          WHERE housekeeping_task_id IS NULL AND lower(department) LIKE 'housekeeping%'""")
        db.execute("""UPDATE engineering_tickets SET guest_request_id=(
          SELECT g.id FROM guest_requests g WHERE g.title=engineering_tickets.title
            AND engineering_tickets.location IN ('Room ' || g.room_number,g.room_number)
            AND lower(g.department) LIKE 'engineering%'
            AND NOT EXISTS(SELECT 1 FROM engineering_tickets linked WHERE linked.guest_request_id=g.id)
          ORDER BY g.id DESC LIMIT 1)
          WHERE guest_request_id IS NULL""")
        resource_columns = {r[1] for r in db.execute("PRAGMA table_info(resource_readings)")}
        if "reading_type" not in resource_columns:
            db.execute("ALTER TABLE resource_readings ADD COLUMN reading_type TEXT NOT NULL DEFAULT 'actual'")
        if "external_id" not in resource_columns:
            db.execute("ALTER TABLE resource_readings ADD COLUMN external_id TEXT")
        db.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_resource_external_id ON resource_readings(external_id)")
        today = date.today()
        for index, booking in enumerate(db.execute("SELECT id FROM reservations WHERE arrival_date IS NULL OR departure_date IS NULL").fetchall()):
            arrival = today + timedelta(days=0 if index < 6 else 1)
            departure = arrival + timedelta(days=1 + (index % 3))
            db.execute("UPDATE reservations SET arrival_date=?,departure_date=?,updated_at=? WHERE id=?",
                       (arrival.isoformat(), departure.isoformat(), now_iso(), booking[0]))
        if db.execute("SELECT COUNT(*) FROM reservations").fetchone()[0] == 0:
            created = now_iso()
            guests = [
              ("Sarah Kim","sarah.kim@email.com","204","Deluxe King","Arriving","10:30 AM","Direct","18–20 Mar",14900,"SK","av-green"),
              ("Marcus Chen","m.chen@email.com","112","Classic Queen","Expected","11:00 AM","Booking.com","18–21 Mar",16800,"MC","av-blue"),
              ("Anika Patel","anika.p@email.com","318","Terrace Suite","Arriving","11:45 AM","Direct","18–22 Mar",38400,"AP","av-peach"),
              ("James Rivera","j.rivera@email.com","206","Deluxe King","Expected","12:15 PM","WhatsApp","18–19 Mar",7450,"JR","av-lilac"),
              ("Lena Fischer","l.fischer@email.com","405","Garden Suite","Expected","1:00 PM","Expedia","18–21 Mar",28700,"LF","av-green"),
              ("Dev Malhotra","dev.m@email.com","109","Classic Queen","Arriving","2:30 PM","Direct","18–19 Mar",6900,"DM","av-blue"),
              ("Olivia Brown","o.brown@email.com","302","Deluxe King","Expected","3:00 PM","Booking.com","18–20 Mar",14900,"OB","av-peach"),
              ("Ravi Iyer","r.iyer@email.com","401","Garden Suite","Expected","4:15 PM","Direct","18–23 Mar",47800,"RI","av-lilac"),
            ]
            db.executemany("""INSERT INTO reservations(guest_name,email,room_number,room_type,status,arrival_time,channel,stay,amount,initials,color,created_at)
              VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""", [(*g, created) for g in guests])
            requests = [
              ("Sarah Kim","204","Early check-in request","Arriving ahead of schedule · Room is ready","Front desk","High","SK","av-green"),
              ("Anika Patel","318","Airport transfer","Pickup for 2 guests · Flight AI 863 at 6:40 PM","Concierge","Normal","AP","av-peach"),
              ("James Rivera","112","Extra towels requested","2 bath towels and 2 hand towels","Housekeeping","Normal","JR","av-lilac"),
              ("Olivia Brown","302","Air conditioning issue","Room feels warm · Engineering notified","Engineering","High","OB","av-blue"),
            ]
            db.executemany("""INSERT INTO guest_requests(guest_name,room_number,title,detail,department,priority,initials,color,created_at)
              VALUES(?,?,?,?,?,?,?,?,?)""", [(*r, created) for r in requests])
            tickets = [
              ("ENG-0248","AC not cooling","Room 302","Split unit making noise; room temperature above target.","HVAC","CoolAir Services","Urgent","Urgent","SLA due in 22 min"),
              ("ENG-0246","Water pressure low","Room 215","Guest reported low shower pressure.","Plumbing","In-house · Rohan","Normal","In progress","Updated 18 min ago"),
              ("ENG-0245","Elevator inspection","West wing lift","Scheduled quarterly inspection for west wing lift.","Safety","Metro Lift Co.","Normal","In progress","Due by 3:00 PM"),
              ("ENG-0241","Replace corridor light","3rd floor east wing","LED fixture flickering.","Electrical","In-house · Vikram","Normal","Resolved","Closed at 9:32 AM"),
              ("ENG-0238","Pool pump servicing","Rooftop pool","Preventive maintenance for circulation pump.","Facilities","AquaTech","Normal","In progress","Scheduled 2:00 PM"),
            ]
            db.executemany("""INSERT INTO engineering_tickets(ticket_code,title,location,detail,department,vendor,priority,status,deadline,created_at)
              VALUES(?,?,?,?,?,?,?,?,?,?)""", [(*t, created) for t in tickets])
            entries = [
              ("FOL-8421","Sarah Kim · 204","Room charge","Amara Mehta",7450,"Nightly room rate"),
              ("FOL-8419","Room 318 · Minibar","Ancillary","Front desk",1250,"Minibar items"),
              ("FOL-8418","Marcus Chen · 112","Deposit","Amara Mehta",5000,"Advance deposit"),
              ("FOL-8416","Room 206 · Breakfast","F&B","Restaurant POS",1800,"Breakfast service"),
            ]
            db.executemany("""INSERT INTO folio_entries(entry_code,guest_room,charge_type,posted_by,amount,description,created_at)
              VALUES(?,?,?,?,?,?,?)""", [(*e, created) for e in entries])
        if db.execute("SELECT COUNT(*) FROM rooms").fetchone()[0] == 0:
            room_types = ["Classic Queen", "Deluxe King", "Garden Suite", "Terrace Suite"]
            occupied_rooms = {101,103,105,107,110,201,202,205,207,208,210,212,301,303,304,306,307,309,311,312,402,403,406,407,408,409,410,411,412}
            dirty_rooms = {104,203}
            cleaning_rooms = {108,211,310}
            ooo_rooms = {106}
            for floor in range(1, 5):
                room_numbers = list(range(floor * 100 + 1, floor * 100 + 13))
                if floor == 3:
                    room_numbers[-1] = 318
                for room_num in room_numbers:
                    status = "occupied" if room_num in occupied_rooms else "dirty" if room_num in dirty_rooms else "cleaning" if room_num in cleaning_rooms else "out_of_order" if room_num in ooo_rooms else "ready"
                    rtype = "Terrace Suite" if room_num in (301,304,307,312,403,406,410) else "Garden Suite" if room_num in (106,111,202,208,212,302,308,311,401,402,405,408,412) else "Deluxe King" if room_num % 3 else "Classic Queen"
                    db.execute("INSERT INTO rooms(room_number,floor,room_type,status,updated_at) VALUES(?,?,?,?,?)", (str(room_num), floor, rtype, status, now_iso()))
            for reservation in db.execute("SELECT room_number,guest_name,status,arrival_time FROM reservations WHERE room_number<>''"):
                room = reservation[0]
                if db.execute("SELECT 1 FROM rooms WHERE room_number=?", (room,)).fetchone():
                    status = "occupied" if reservation[2] == "In-house" else None
                    db.execute("UPDATE rooms SET guest_name=?,next_arrival=?,status=COALESCE(?,status),updated_at=? WHERE room_number=?",
                               (reservation[1], reservation[3], status, now_iso(), room))
        if db.execute("SELECT COUNT(*) FROM housekeeping_tasks").fetchone()[0] == 0:
            sample_tasks = [("104", "Checkout clean", "Neha Sharma", "10:30", "High", "Prioritize: arrival at 11:45"),
                            ("203", "Checkout clean", "Maya Das", "11:00", "High", "Early arrival request"),
                            ("108", "Stayover service", "Neha Sharma", "12:30", "Normal", "Guest requested service"),
                            ("310", "Deep clean", "Unassigned", "2:00 PM", "Low", "Scheduled maintenance clean")]
            db.executemany("""INSERT INTO housekeeping_tasks(room_number,task_type,assignee,due_time,priority,notes,status,created_at)
              VALUES(?,?,?,?,?,?,'Assigned',?)""", [(*t, now_iso()) for t in sample_tasks])
        if db.execute("SELECT COUNT(*) FROM team_shifts").fetchone()[0] == 0:
            sample_shifts = [("Rohan Kapoor", "Front desk", "08:00", "17:00"),
                             ("Neha Sharma", "Housekeeping", "07:00", "15:00"),
                             ("Maya Das", "Housekeeping", "09:00", "18:00"),
                             ("Priya Nair", "Housekeeping", "14:00", "23:00"),
                             ("Vikram Rao", "Engineering", "08:00", "17:00")]
            db.executemany("INSERT INTO team_shifts(staff_name,department,start_time,end_time,created_at) VALUES(?,?,?,?,?)",
                           [(*s, now_iso()) for s in sample_shifts])
        db.execute("INSERT OR IGNORE INTO property_settings(id,property_name,currency,timezone,tax_percent,updated_at) VALUES(1,'The Slate House','INR','Asia/Kolkata',12,?)", (now_iso(),))
        for staff_row in db.execute("SELECT DISTINCT staff_name,department FROM team_shifts").fetchall():
            role = "Housekeeping associate" if "Housekeeping" in staff_row[1] else staff_row[1] + " team"
            if not db.execute("SELECT 1 FROM staff WHERE lower(name)=lower(?) AND lower(department)=lower(?) LIMIT 1", (staff_row[0],staff_row[1])).fetchone():
                db.execute("INSERT INTO staff(name,department,role,created_at) VALUES(?,?,?,?)", (staff_row[0], staff_row[1], role, now_iso()))
        if not db.execute("SELECT 1 FROM staff WHERE lower(name)='amara mehta' AND lower(department)='management' LIMIT 1").fetchone():
            db.execute("INSERT INTO staff(name,department,role,created_at) VALUES('Amara Mehta','Management','Hotel manager',?)", (now_iso(),))
        for guest in db.execute("SELECT DISTINCT guest_name,email FROM reservations WHERE email<>''").fetchall():
            db.execute("INSERT OR IGNORE INTO guest_profiles(name,email,created_at) VALUES(?,?,?)", (guest[0], guest[1], now_iso()))
        if db.execute("SELECT COUNT(*) FROM guest_messages").fetchone()[0] == 0:
            messages = [("Sarah Kim","204","WhatsApp","Inbound","Thank you! Could we also get two extra pillows?","Unread"),
                        ("James Rivera","112","SMS","Inbound","Our flight is delayed, arriving around 11 PM.","Read"),
                        ("Anika Patel","318","WhatsApp","Inbound","Is the rooftop pool open this evening?","Read")]
            db.executemany("INSERT INTO guest_messages(guest_name,room_number,channel,direction,message,status,created_at) VALUES(?,?,?,?,?,?,?)",
                           [(*m, now_iso()) for m in messages])
        if db.execute("SELECT COUNT(*) FROM guest_feedback").fetchone()[0] == 0:
            feedback = [("Sarah Kim","204",5,"Warm welcome and a very comfortable room.","In stay"),
                        ("Anika Patel","318",5,"Beautiful suite. The team was thoughtful.","Post stay"),
                        ("James Rivera","112",4,"Great location; quick response from the desk.","Post stay")]
            db.executemany("INSERT INTO guest_feedback(guest_name,room_number,rating,comment,source,created_at) VALUES(?,?,?,?,?,?)",
                           [(*f, now_iso()) for f in feedback])
        if db.execute("SELECT COUNT(*) FROM payments").fetchone()[0] == 0:
            sample_payments = [("Sarah Kim · 204","Card",7450,"Captured","PAY-3001"),
                               ("Marcus Chen · 112","UPI",5000,"Captured","PAY-3002"),
                               ("Room 318","Card",12000,"Pending","PAY-3003")]
            db.executemany("INSERT INTO payments(guest_room,method,amount,status,reference,created_at) VALUES(?,?,?,?,?,?)",
                           [(*p, now_iso()) for p in sample_payments])
        if db.execute("SELECT COUNT(*) FROM vendors").fetchone()[0] == 0:
            sample_vendors = [("CoolAir Services","HVAC","Nikhil Das","+91 90000 11122",4),
                              ("Metro Lift Co.","Elevator","Service desk","+91 90000 11123",8),
                              ("AquaTech","Pool systems","Rina Shah","+91 90000 11124",12)]
            db.executemany("INSERT INTO vendors(name,category,contact,phone,sla_hours,created_at) VALUES(?,?,?,?,?,?)",
                           [(*v, now_iso()) for v in sample_vendors])
        if db.execute("SELECT COUNT(*) FROM assets").fetchone()[0] == 0:
            vendor_map = {r["name"]:r["id"] for r in db.execute("SELECT id,name FROM vendors")}
            assets = [("West wing elevator","Elevator","West wing","Metro Lift Co.","LIFT-W-01","Operational","2026-11-20","2027-02-20"),
                      ("Rooftop pool pump","Pool systems","Rooftop","AquaTech","POOL-P-02","Operational","2026-10-03","2027-01-03"),
                      ("Central chiller","HVAC","Plant room","CoolAir Services","HVAC-C-01","Service due","2026-09-10","2026-12-10")]
            db.executemany("INSERT INTO assets(name,category,location,vendor_id,serial_number,status,last_service,next_service,created_at) VALUES(?,?,?,?,?,?,?,?,?)",
                           [(a,b,c,vendor_map.get(v),serial,status,last,nxt,now_iso()) for a,b,c,v,serial,status,last,nxt in assets])


def record_audit(db: sqlite3.Connection, action: str, entity_type: str, entity_id: int, details: str = "") -> None:
    db.execute("INSERT INTO audit_log(actor,action,entity_type,entity_id,details,created_at) VALUES(?,?,?,?,?,?)",
               ("Amara Mehta", action, entity_type, entity_id, details, now_iso()))


def row_dict(row: sqlite3.Row) -> dict:
    return dict(row)


def dashboard(db: sqlite3.Connection) -> dict:
    today = date.today().isoformat()
    rooms_total = db.execute("SELECT COUNT(*) FROM rooms").fetchone()[0]
    occupied = db.execute("SELECT COUNT(*) FROM rooms WHERE status='occupied'").fetchone()[0]
    arrivals_count = db.execute("SELECT COUNT(*) FROM reservations WHERE arrival_date=? AND status IN ('Arriving','Expected')", (today,)).fetchone()[0]
    departures_count = db.execute("SELECT COUNT(*) FROM reservations WHERE departure_date=? AND status='In-house'", (today,)).fetchone()[0]
    requests = db.execute("SELECT COUNT(*) FROM guest_requests WHERE status='Open'").fetchone()[0]
    urgent = db.execute("SELECT COUNT(*) FROM engineering_tickets WHERE priority='Urgent' AND status NOT IN ('Resolved','Cancelled')").fetchone()[0]
    revenue = db.execute("SELECT COALESCE(SUM(amount),0) FROM folio_entries WHERE date(created_at)=?", (today,)).fetchone()[0]
    open_folios = db.execute("SELECT COUNT(DISTINCT room_number) FROM reservations WHERE status='In-house'").fetchone()[0]
    total_rooms = max(1, rooms_total)
    arrivals = [row_dict(r) for r in db.execute("SELECT * FROM reservations WHERE arrival_date=? AND status IN ('Arriving','Expected') ORDER BY arrival_time,id", (today,))]
    departures = [row_dict(r) for r in db.execute("SELECT * FROM reservations WHERE departure_date=? AND status='In-house' ORDER BY guest_name", (today,))]
    return {"today": today, "property": db.execute("SELECT property_name FROM property_settings WHERE id=1").fetchone()[0],
            "occupancy": round(100 * occupied / total_rooms), "occupied": occupied, "total_rooms": rooms_total,
            "arrivals_count": arrivals_count, "departures_count": departures_count, "revenue_today": revenue,
            "open_requests": requests, "urgent_tickets": urgent, "open_folios": open_folios,
            "arrivals": arrivals, "departures": departures,
            "requests": [row_dict(r) for r in db.execute("SELECT * FROM guest_requests WHERE status='Open' ORDER BY CASE priority WHEN 'Urgent' THEN 0 WHEN 'High' THEN 1 ELSE 2 END,id DESC LIMIT 8")],
            "tickets": [row_dict(r) for r in db.execute("SELECT * FROM engineering_tickets ORDER BY id DESC LIMIT 8")],
            "ledger": [row_dict(r) for r in db.execute("SELECT * FROM folio_entries ORDER BY id DESC LIMIT 10")]}


class Handler(BaseHTTPRequestHandler):
    server_version = "CommuoneHMS/1.0"

    def log_message(self, fmt: str, *args) -> None:
        print(f"[{self.log_date_time_string()}] {fmt % args}")

    def send_json(self, value: object, status: int = 200) -> None:
        body = json.dumps(value, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def set_cookie(self, token: str | None) -> None:
        self._cookie = token

    def current_user(self) -> dict | None:
        cookie = self.headers.get("Cookie", "")
        token = next((part.strip().split("=", 1)[1] for part in cookie.split(";") if part.strip().startswith("hms_session=")), None)
        session = SESSIONS.get(token or "")
        if not session: return None
        user, expires = session
        if expires < time.time(): SESSIONS.pop(token, None); return None
        SESSIONS[token] = (user, time.time() + SESSION_TTL)
        return user

    def role_allowed(self, path: str, method: str, user: dict) -> bool:
        role = user.get("role")
        if role in ("admin", "manager"): return True
        if path.startswith("/api/users") or path in ("/api/settings", "/api/export", "/api/backup"): return False
        if path.startswith("/api/auth/"): return True
        if path == "/api/integrations/status": return True
        if role == "finance": return path in ("/api/dashboard", "/api/finance", "/api/ledger", "/api/payments", "/api/reports", "/api/schema") or path.startswith(("/api/finance/", "/api/ledger/", "/api/payments/"))
        if role == "housekeeping":
            readable = ("/api/dashboard", "/api/rooms", "/api/housekeeping", "/api/requests", "/api/staff", "/api/shifts", "/api/intelligence", "/api/schema")
            if method == "GET": return path in readable or any(path.startswith(prefix + "/") for prefix in readable)
            return method == "PATCH" and (path.startswith("/api/housekeeping/") or path.startswith("/api/requests/"))
        if role == "engineering":
            allowed = ("/api/dashboard", "/api/rooms", "/api/tickets", "/api/vendors", "/api/assets", "/api/staff", "/api/shifts", "/api/intelligence", "/api/resources", "/api/schema")
            if method == "GET": return path in allowed or any(path.startswith(prefix + "/") for prefix in allowed)
            if method == "POST": return path in ("/api/tickets", "/api/assets", "/api/vendors", "/api/resources")
            return method == "PATCH" and any(path.startswith(prefix + "/") for prefix in ("/api/tickets", "/api/assets", "/api/vendors", "/api/resources"))
        if role == "front_desk":
            allowed = ("/api/dashboard", "/api/intelligence", "/api/reservations", "/api/rooms", "/api/housekeeping", "/api/requests", "/api/tickets", "/api/staff", "/api/shifts", "/api/guests", "/api/messages", "/api/feedback", "/api/preferences", "/api/payments", "/api/finance", "/api/ledger", "/api/reports", "/api/schema")
            if method == "GET": return path in allowed or any(path.startswith(prefix + "/") for prefix in allowed)
            if method == "POST": return path in ("/api/reservations", "/api/requests", "/api/messages", "/api/feedback", "/api/preferences", "/api/payments", "/api/payments/create-order", "/api/payments/verify")
            return method == "PATCH" and (path.startswith("/api/reservations/") or path.startswith("/api/requests/"))
        return False

    def require_auth(self, path: str, method: str) -> dict | None:
        user = self.current_user()
        if not user:
            self.send_json({"error":"Authentication required"}, 401); return None
        if not self.role_allowed(path, method, user):
            self.send_json({"error":"Your role does not have access to this action"}, 403); return None
        return user

    def auth_api(self, path: str) -> bool:
        if path == "/api/auth/status" and self.command == "GET":
            with connect() as db: count = db.execute("SELECT COUNT(*) FROM app_users").fetchone()[0]
            self.send_json({"setup_required":count == 0, "integrations":integration_status()}); return True
        if path == "/api/auth/me" and self.command == "GET":
            user = self.current_user(); self.send_json({"user":user} if user else {"user":None}, 200); return True
        if path not in ("/api/auth/setup", "/api/auth/login", "/api/auth/logout") or self.command != "POST": return False
        try:
            data = self.read_json()
            if path.endswith("/logout"):
                cookie = self.headers.get("Cookie", ""); token = next((p.strip().split("=",1)[1] for p in cookie.split(";") if p.strip().startswith("hms_session=")), "")
                SESSIONS.pop(token, None); self.send_response(200); self.send_header("Set-Cookie", "hms_session=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0"); self.send_header("Content-Type","application/json"); self.end_headers(); self.wfile.write(b'{"ok":true}'); return True
            if path.endswith("/setup"):
                with connect() as db:
                    if db.execute("SELECT COUNT(*) FROM app_users").fetchone()[0]: self.send_json({"error":"Initial setup is already complete"}, 409); return True
                    expected = os.getenv("HMS_SETUP_TOKEN")
                    if not expected:
                        expected = getattr(self.server, "setup_token", "")
                    if not expected or not hmac.compare_digest(str(data.get("setup_token", "")), expected): self.send_json({"error":"Invalid setup token. Use the token printed by the server."}, 403); return True
                    username, name, password = str(data.get("username", "")).strip().lower(), str(data.get("name", "")).strip(), str(data.get("password", ""))
                    if len(username) < 3 or len(password) < 12 or not name: raise ValueError("Provide a name, username (3+ characters), and password (12+ characters).")
                    salt, hashed = password_hash(password)
                    cur = db.execute("INSERT INTO app_users(username,name,role,salt,password_hash,created_at) VALUES(?,?,'admin',?,?,?)", (username,name,salt,hashed,now_iso()))
                user = {"id":cur.lastrowid,"username":username,"name":name,"role":"admin"}
            else:
                ip = self.client_address[0]
                failures = [stamp for stamp in FAILED_LOGINS.get(ip, []) if stamp > time.time()-900]
                FAILED_LOGINS[ip] = failures
                if len(failures) >= 10: self.send_json({"error":"Too many sign-in attempts. Try again in 15 minutes."},429); return True
                with connect() as db: row = db.execute("SELECT u.*,s.name AS staff_name FROM app_users u LEFT JOIN staff s ON s.id=u.staff_id AND s.active=1 WHERE lower(u.username)=lower(?) AND u.active=1", (str(data.get("username", "")),)).fetchone()
                if not row:
                    failures.append(time.time()); FAILED_LOGINS[ip]=failures
                    self.send_json({"error":"Invalid username or password"}, 401); return True
                candidate = hashlib.pbkdf2_hmac("sha256", str(data.get("password", "")).encode(), base64.b64decode(row["salt"]), 310000)
                if not hmac.compare_digest(base64.b64encode(candidate).decode(), row["password_hash"]):
                    failures.append(time.time()); FAILED_LOGINS[ip]=failures
                    self.send_json({"error":"Invalid username or password"}, 401); return True
                FAILED_LOGINS.pop(ip, None)
                user = {"id":row["id"],"username":row["username"],"name":row["name"],"role":row["role"],"staff_id":row["staff_id"],"staff_name":row["staff_name"] or row["name"]}
            token = secrets.token_urlsafe(32); SESSIONS[token] = (user, time.time()+SESSION_TTL)
            self.send_response(200); self.send_header("Set-Cookie", f"hms_session={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={SESSION_TTL}" + ("; Secure" if os.getenv("HMS_COOKIE_SECURE")=="1" else "")); self.send_header("Content-Type","application/json; charset=utf-8"); self.send_header("Cache-Control","no-store"); self.end_headers(); self.wfile.write(json.dumps({"user":user}).encode()); return True
        except (ValueError, TypeError, sqlite3.IntegrityError) as exc:
            self.send_json({"error":str(exc)}, 400); return True

    def read_json(self) -> dict:
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if length > 1_000_000:
                raise ValueError("Request body is too large")
            data = json.loads(self.rfile.read(length) or b"{}")
            if not isinstance(data, dict):
                raise ValueError("Expected a JSON object")
            return data
        except (json.JSONDecodeError, ValueError) as exc:
            raise ValueError(str(exc)) from exc

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path = unquote(parsed.path)
        if path.startswith("/api/"):
            if self.auth_api(path): return
            if path not in ("/api/health", "/api/guest-departments") and not self.require_auth(path, "GET"): return
            if path == "/api/users" and (self.current_user() or {}).get("role") != "admin": return self.send_json({"error":"Administrator role required"},403)
            self.api_get(path, parse_qs(parsed.query))
            return
        rel = "index.html" if path in ("/", "") else path.lstrip("/")
        file_path = (BASE / rel).resolve()
        if BASE not in file_path.parents and file_path != BASE:
            self.send_error(403)
            return
        if not file_path.is_file():
            self.send_error(404)
            return
        data = file_path.read_bytes()
        self.send_response(200)
        mime = mimetypes.guess_type(file_path.name)[0] or "application/octet-stream"
        if mime.startswith("text/") or mime in ("application/javascript", "application/json"):
            mime += "; charset=utf-8"
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def api_get(self, path: str, query: dict[str, list[str]] | None = None) -> None:
        query = query or {}
        user = self.current_user() or {}
        role = user.get("role", "")
        with connect() as db:
            if path == "/api/integrations/status":
                return self.send_json(integration_status())
            if path == "/api/users":
                return self.send_json([dict(r) for r in db.execute("SELECT u.id,u.username,u.name,u.role,u.active,u.created_at,u.staff_id,s.name AS staff_name,s.department FROM app_users u LEFT JOIN staff s ON s.id=u.staff_id ORDER BY u.name")])
            if path == "/api/staff/options":
                rows = [row_dict(r) for r in db.execute("SELECT MIN(id) AS id,name,department,MAX(role) AS role FROM staff WHERE active=1 GROUP BY lower(trim(name)),lower(trim(department)) ORDER BY department,name")]
                if role not in ("admin", "manager"):
                    department = {"housekeeping":"Housekeeping", "engineering":"Engineering", "front_desk":"Front desk"}.get(role)
                    rows = [item for item in rows if department and department_matches(department, item["department"])]
                return self.send_json(rows)
            if path == "/api/guest-departments":
                base = ["Front desk", "Housekeeping", "Concierge", "Engineering", "Restaurant"]
                hidden = {"management", "finance", "admin", "human resources", "human_resources"}
                custom = [r[0] for r in db.execute("SELECT DISTINCT department FROM staff WHERE active=1 ORDER BY department") if r[0] and r[0].strip().casefold() not in hidden]
                return self.send_json(list(dict.fromkeys(base + custom)))
            if path == "/api/health":
                return self.send_json({"status": "ok", "database": DB_PATH.name})
            if path == "/api/dashboard":
                data = dashboard(db)
                if role in ("housekeeping", "engineering", "finance"):
                    safe = {key:data[key] for key in ("today","property","occupancy","occupied","total_rooms","arrivals_count","departures_count")}
                    safe["revenue_today"] = data["revenue_today"] if role == "finance" else 0
                    safe["open_requests"] = db.execute("SELECT COUNT(*) FROM guest_requests WHERE status='Open' AND lower(department) LIKE 'housekeeping%' ").fetchone()[0] if role == "housekeeping" else 0
                    safe["urgent_tickets"] = db.execute("SELECT COUNT(*) FROM engineering_tickets WHERE priority='Urgent' AND status NOT IN ('Resolved','Cancelled')").fetchone()[0] if role == "engineering" else 0
                    return self.send_json(safe)
                return self.send_json(data)
            if path == "/api/intelligence":
                today = date.today().isoformat()
                alerts = []
                for r in db.execute("""SELECT b.id,b.guest_name,b.room_number,b.arrival_time,rm.status FROM reservations b
                  LEFT JOIN rooms rm ON rm.room_number=b.room_number WHERE b.arrival_date=? AND b.status IN ('Arriving','Expected')""", (today,)):
                    if r["status"] not in ("ready", "occupied"):
                        alerts.append({"kind":"arrival", "severity":"high", "title":f"Arrival at risk: room {r['room_number']}", "detail":f"{r['guest_name']} is due {r['arrival_time']}; room status is {r['status'] or 'unknown'}.", "room":r["room_number"], "reservation_id":r["id"]})
                for t in db.execute("SELECT id,room_number,task_type,assignee,due_time,priority,status FROM housekeeping_tasks WHERE status NOT IN ('Ready','Cancelled')"):
                    if t["due_time"] and len(t["due_time"]) >= 10 and t["due_time"][:10] < today:
                        alerts.append({"kind":"housekeeping", "severity":"high", "title":f"Overdue room task: {t['room_number']}", "detail":f"{t['task_type']} · {t['status']} · {t['assignee'] or 'Unassigned'}", "room":t["room_number"], "task_id":t["id"]})
                for t in db.execute("SELECT id,ticket_code,title,location,priority FROM engineering_tickets WHERE status NOT IN ('Resolved','Cancelled') AND priority='Urgent'"):
                    alerts.append({"kind":"engineering", "severity":"urgent", "title":f"Urgent maintenance: {t['title']}", "detail":f"{t['ticket_code']} · {t['location']}", "ticket_id":t["id"]})
                for r in db.execute("SELECT id,guest_name,room_number,title,created_at FROM guest_requests WHERE status='Open'"):
                    age = max(0, int((datetime.now(timezone.utc)-datetime.fromisoformat(r["created_at"])).total_seconds()/60))
                    if age >= 15:
                        alerts.append({"kind":"guest", "severity":"high" if age >= 30 else "normal", "title":f"Guest request waiting {age} min", "detail":f"{r['title']} · {r['guest_name']} · room {r['room_number']}", "request_id":r["id"]})
                workload = []
                staff = db.execute("SELECT MIN(id) AS id,name,department,MAX(role) AS role,MAX(skills) AS skills FROM staff WHERE active=1 GROUP BY lower(trim(name)),lower(trim(department)) ORDER BY name").fetchall()
                shifts = db.execute("SELECT staff_name,department FROM team_shifts").fetchall()
                shift_names = set()
                current_time = datetime.now().strftime("%H:%M")
                for shift in db.execute("SELECT staff_name,start_time,end_time FROM team_shifts"):
                    start, end = shift["start_time"][:5], shift["end_time"][:5]
                    active_now = start <= current_time <= end if start <= end else current_time >= start or current_time <= end
                    if active_now:
                        shift_names.add(shift["staff_name"])
                for person in staff:
                    assigned = db.execute("SELECT COUNT(*) FROM housekeeping_tasks WHERE assignee=? AND status NOT IN ('Ready','Cancelled')", (person["name"],)).fetchone()[0]
                    suggested = db.execute("SELECT COUNT(*) FROM guest_requests WHERE assignee=? AND status='Open'", (person["name"],)).fetchone()[0]
                    workload.append({"name":person["name"],"department":person["department"],"role":person["role"],"skills":person["skills"],"active_shift":person["name"] in shift_names,"open_tasks":assigned,"open_requests":suggested,"load":assigned+suggested})
                suggestions = []
                for task in db.execute("SELECT id,room_number,task_type,priority FROM housekeeping_tasks WHERE status IN ('Unassigned','Pending')"):
                    eligible = [p for p in workload if "house" in (p["department"]+" "+p["role"]).lower()]
                    task_terms = [word for word in task["task_type"].lower().replace("-", " ").split() if word not in ("clean", "service", "room", "guest", "request", "the", "and")]
                    skilled = [p for p in eligible if not p["skills"] or "housekeeping" in p["skills"].lower() or any(term in p["skills"].lower() for term in task_terms)]
                    if skilled:
                        eligible = skilled
                    if eligible:
                        best = min(eligible, key=lambda p:(not p["active_shift"],p["load"],p["name"]))
                        skill_note = "skill match; " if best["skills"] and ("housekeeping" in best["skills"].lower() or any(term in best["skills"].lower() for term in task_terms)) else ""
                        suggestions.append({"task_id":task["id"],"room":task["room_number"],"task_type":task["task_type"],"priority":task["priority"],"suggested_staff":best["name"],"reason":f"{skill_note}lowest open workload ({best['load']}); {'on a scheduled shift' if best['active_shift'] else 'no matching shift recorded'}"})
                readings = db.execute("""SELECT resource,unit,COUNT(*) AS readings,
                  ROUND(SUM(CASE WHEN reading_type='actual' THEN quantity ELSE 0 END),2) AS quantity,
                  ROUND(SUM(CASE WHEN reading_type='actual' THEN cost ELSE 0 END),2) AS cost,
                  ROUND(SUM(CASE WHEN reading_type='baseline' THEN quantity ELSE 0 END),2) AS baseline_quantity,
                  ROUND(SUM(CASE WHEN reading_type='baseline' THEN cost ELSE 0 END),2) AS baseline_cost,
                  MAX(CASE WHEN reading_type='actual' THEN 1 ELSE 0 END) AS has_actual,
                  MAX(CASE WHEN reading_type='baseline' THEN 1 ELSE 0 END) AS has_baseline
                  FROM resource_readings WHERE date(recorded_at)>=date('now','-30 days') GROUP BY resource,unit ORDER BY resource""").fetchall()
                arrival_count = db.execute("SELECT COUNT(*) FROM reservations WHERE arrival_date BETWEEN ? AND date(?, '+2 days') AND status IN ('Arriving','Expected')", (today,today)).fetchone()[0]
                dirty = db.execute("SELECT COUNT(*) FROM rooms WHERE status IN ('dirty','cleaning','inspection')").fetchone()[0]
                available = db.execute("SELECT COUNT(*) FROM rooms WHERE status='ready'").fetchone()[0]
                if role == "housekeeping":
                    alerts = [item for item in alerts if item["kind"] == "housekeeping"]
                    workload = [item for item in workload if department_matches("Housekeeping", item["department"])]
                    names = {item["name"] for item in workload}
                    suggestions = [item for item in suggestions if item["suggested_staff"] in names]
                elif role == "engineering":
                    alerts = [item for item in alerts if item["kind"] == "engineering"]
                    workload = [item for item in workload if department_matches("Engineering", item["department"])]
                    suggestions = []
                return self.send_json({"generated_at":now_iso(),"alerts":alerts,"workload":workload,"assignment_suggestions":suggestions,"resources":[row_dict(x) for x in readings],"planning":{"arrivals_next_3_days":arrival_count,"ready_rooms":available,"rooms_in_turnaround":dirty,"rooms_needed_after_late_checkout":max(0,arrival_count-available),"note":"Planning estimate uses current inventory and arrivals; confirm departures and staffing before acting."}})
            if path == "/api/resources":
                return self.send_json([row_dict(r) for r in db.execute("SELECT * FROM resource_readings ORDER BY recorded_at DESC LIMIT 200")])
            if path == "/api/export":
                tables = ("reservations","rooms","housekeeping_tasks","guest_requests","guest_profiles","engineering_tickets","staff","team_shifts","folio_entries","payments","resource_readings","audit_log")
                return self.send_json({table:[row_dict(r) for r in db.execute(f"SELECT * FROM {table}")] for table in tables})
            if path == "/api/backup":
                target = sqlite3.connect(":memory:")
                db.backup(target)
                payload = target.serialize()
                target.close()
                self.send_response(200)
                self.send_header("Content-Type", "application/vnd.sqlite3")
                self.send_header("Content-Disposition", "attachment; filename=commuone-hms-backup.db")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                return
            if path == "/api/schema":
                return self.send_json({"version":3,"base_url":"/api","authentication":"staff sessions required; /auth/status and /auth/login are public","endpoints":{"GET":"/dashboard /intelligence /reservations /rooms /housekeeping /requests /tickets /staff /shifts /guests /resources /finance /reports /export /integrations/status","POST":"/auth/setup /auth/login /auth/logout /reservations /requests /guest-request /tickets /housekeeping /inspections /shifts /messages /feedback /payments /payments/create-order /payments/verify /staff /vendors /assets /preferences /resources /integrations/meter /webhooks/razorpay","PATCH":"/requests/{id} /reservations/{id} /housekeeping/{id} /rooms/{room} /users/{id}"},"integrations":integration_status()})
            if path == "/api/reservations":
                clauses, params = [], []
                if query.get("status", ["all"])[0] != "all":
                    clauses.append("status=?"); params.append(query["status"][0])
                if query.get("from", [""])[0]:
                    clauses.append("departure_date>=?"); params.append(query["from"][0])
                if query.get("to", [""])[0]:
                    clauses.append("arrival_date<=?"); params.append(query["to"][0])
                if query.get("q", [""])[0]:
                    clauses.append("(guest_name LIKE ? OR email LIKE ? OR room_number LIKE ?")
                    params.extend([f"%{query['q'][0]}%"]*3)
                    clauses[-1] += ")"
                where = " WHERE " + " AND ".join(clauses) if clauses else ""
                return self.send_json([row_dict(r) for r in db.execute(f"SELECT * FROM reservations{where} ORDER BY arrival_date DESC,id DESC", params)])
            if path == "/api/requests":
                rows = [row_dict(r) for r in db.execute("SELECT * FROM guest_requests ORDER BY id DESC")]
                if role == "housekeeping": rows = [item for item in rows if department_matches("Housekeeping", item["department"])]
                return self.send_json(rows)
            if path == "/api/tickets":
                return self.send_json([row_dict(r) for r in db.execute("SELECT * FROM engineering_tickets ORDER BY id DESC")])
            if path == "/api/ledger":
                return self.send_json([row_dict(r) for r in db.execute("SELECT * FROM folio_entries ORDER BY id DESC")])
            if path == "/api/finance":
                start = query.get("from", [(date.today()-timedelta(days=6)).isoformat()])[0]
                end = query.get("to", [date.today().isoformat()])[0]
                total = db.execute("SELECT COALESCE(SUM(amount),0) FROM folio_entries WHERE date(created_at) BETWEEN ? AND ?", (start,end)).fetchone()[0]
                nights = db.execute("SELECT COUNT(*) FROM reservations WHERE status='In-house' AND arrival_date<=? AND departure_date>?", (end,start)).fetchone()[0]
                available = max(1, db.execute("SELECT COUNT(*) FROM rooms").fetchone()[0] * max(1,(date.fromisoformat(end)-date.fromisoformat(start)).days+1))
                payments = db.execute("SELECT COALESCE(SUM(amount),0) FROM payments WHERE status='Captured' AND date(created_at) BETWEEN ? AND ?", (start,end)).fetchone()[0]
                folio_total = db.execute("SELECT COALESCE(SUM(amount),0) FROM folio_entries").fetchone()[0]
                paid_total = db.execute("SELECT COALESCE(SUM(amount),0) FROM payments WHERE status='Captured'").fetchone()[0]
                series = []
                start_date, end_date = date.fromisoformat(start), date.fromisoformat(end)
                if end_date < start_date:
                    raise ValueError('End date must not be before start date')
                day_count = max(1, min(90, (end_date-start_date).days + 1))
                for offset in range(day_count-1,-1,-1):
                    day=(end_date-timedelta(days=offset)).isoformat()
                    amount=db.execute("SELECT COALESCE(SUM(amount),0) FROM folio_entries WHERE date(created_at)=?",(day,)).fetchone()[0]
                    series.append({"date":day,"amount":amount})
                return self.send_json({"from":start,"to":end,"revenue":total,"adr":round(total/max(1,nights)),"revpar":round(total/available),
                  "payments":payments,"outstanding":max(0,folio_total-paid_total),"open_folios":db.execute("SELECT COUNT(*) FROM reservations WHERE status='In-house'").fetchone()[0],
                  "series":series,"ledger":[row_dict(r) for r in db.execute("SELECT * FROM folio_entries ORDER BY id DESC LIMIT 40")],
                  "payment_rows":[row_dict(r) for r in db.execute("SELECT * FROM payments ORDER BY id DESC LIMIT 20")]})
            if path == "/api/housekeeping":
                if role == "housekeeping":
                    staff_name = user.get("staff_name") or user.get("name", "")
                    if user.get("staff_id"):
                        rows = db.execute("SELECT * FROM housekeeping_tasks WHERE assignee IN (?, '', 'Unassigned') AND status NOT IN ('Ready','Cancelled') ORDER BY CASE priority WHEN 'Urgent' THEN 0 WHEN 'High' THEN 1 ELSE 2 END,due_time,id DESC", (staff_name,)).fetchall()
                    else:
                        rows = db.execute("SELECT * FROM housekeeping_tasks WHERE status NOT IN ('Ready','Cancelled') ORDER BY CASE priority WHEN 'Urgent' THEN 0 WHEN 'High' THEN 1 ELSE 2 END,due_time,id DESC").fetchall()
                    return self.send_json([row_dict(r) for r in rows])
                return self.send_json([row_dict(r) for r in db.execute("""SELECT t.*,r.guest_name AS arrival_guest,r.arrival_time AS arrival_time
                  FROM housekeeping_tasks t LEFT JOIN reservations r ON r.room_number=t.room_number AND r.status IN ('Arriving','Expected')
                  ORDER BY CASE t.priority WHEN 'Urgent' THEN 0 WHEN 'High' THEN 1 ELSE 2 END,t.due_time,t.id DESC""")])
            if path == "/api/shifts":
                rows = [row_dict(r) for r in db.execute("SELECT * FROM team_shifts ORDER BY id DESC")]
                if role in ("housekeeping", "engineering"):
                    department = "Housekeeping" if role == "housekeeping" else "Engineering"
                    rows = [item for item in rows if department_matches(department, item["department"])]
                return self.send_json(rows)
            if path == "/api/staff":
                rows = [row_dict(r) for r in db.execute("SELECT MIN(id) AS id,name,department,MAX(role) AS role,MAX(phone) AS phone,MAX(email) AS email,1 AS active,MAX(created_at) AS created_at,MAX(skills) AS skills FROM staff WHERE active=1 GROUP BY lower(trim(name)),lower(trim(department)) ORDER BY department,name")]
                if role not in ("admin", "manager"):
                    for item in rows: item.pop("phone", None); item.pop("email", None)
                return self.send_json(rows)
            if path == "/api/messages":
                return self.send_json([row_dict(r) for r in db.execute("SELECT * FROM guest_messages ORDER BY id DESC LIMIT 100")])
            if path == "/api/feedback":
                return self.send_json([row_dict(r) for r in db.execute("SELECT * FROM guest_feedback ORDER BY id DESC LIMIT 100")])
            if path == "/api/guests":
                return self.send_json([row_dict(r) for r in db.execute("""SELECT g.*,COUNT(r.id) AS stay_count,MAX(r.departure_date) AS last_stay
                  FROM guest_profiles g LEFT JOIN reservations r ON lower(r.email)=lower(g.email) GROUP BY g.id ORDER BY g.name""")])
            if path == "/api/vendors":
                return self.send_json([row_dict(r) for r in db.execute("SELECT * FROM vendors ORDER BY name")])
            if path == "/api/assets":
                return self.send_json([row_dict(r) for r in db.execute("""SELECT a.*,v.name AS vendor_name FROM assets a LEFT JOIN vendors v ON v.id=a.vendor_id ORDER BY a.category,a.name""")])
            if path == "/api/settings":
                return self.send_json(row_dict(db.execute("SELECT * FROM property_settings WHERE id=1").fetchone()))
            if path == "/api/reports":
                start=query.get("from",[(date.today()-timedelta(days=6)).isoformat()])[0]
                end=query.get("to",[date.today().isoformat()])[0]
                d = dashboard(db)
                safe_dashboard = {key:d[key] for key in ("today","property","occupancy","occupied","total_rooms","arrivals_count","departures_count")}
                return self.send_json({"from":start,"to":end,"dashboard":safe_dashboard,
                  "finance":db.execute("SELECT COUNT(*) AS entries,COALESCE(SUM(amount),0) AS revenue,COUNT(DISTINCT guest_room) AS folios FROM folio_entries WHERE date(created_at) BETWEEN ? AND ?",(start,end)).fetchone().keys() and row_dict(db.execute("SELECT COUNT(*) AS entries,COALESCE(SUM(amount),0) AS revenue,COUNT(DISTINCT guest_room) AS folios FROM folio_entries WHERE date(created_at) BETWEEN ? AND ?",(start,end)).fetchone()),
                  "rooms":[row_dict(r) for r in db.execute("SELECT status,COUNT(*) AS count FROM rooms GROUP BY status")],
                  "requests":row_dict(db.execute("SELECT COUNT(*) AS total,SUM(CASE WHEN status='Resolved' THEN 1 ELSE 0 END) AS resolved FROM guest_requests WHERE date(created_at) BETWEEN ? AND ?",(start,end)).fetchone()),
                  "tickets":row_dict(db.execute("SELECT COUNT(*) AS total,SUM(CASE WHEN status='Resolved' THEN 1 ELSE 0 END) AS resolved FROM engineering_tickets WHERE date(created_at) BETWEEN ? AND ?",(start,end)).fetchone()),
                  "arrivals":[row_dict(r) for r in db.execute("SELECT arrival_date,COUNT(*) AS count FROM reservations WHERE arrival_date BETWEEN ? AND ? AND status<>'Cancelled' GROUP BY arrival_date ORDER BY arrival_date",(start,end))]})
            if path == "/api/rooms":
                rooms = []
                for row in db.execute("SELECT * FROM rooms ORDER BY floor,room_number"):
                    item = row_dict(row)
                    arrival = db.execute("SELECT guest_name,arrival_time FROM reservations WHERE room_number=? AND status IN ('Arriving','Expected') ORDER BY id DESC LIMIT 1", (item["room_number"],)).fetchone()
                    item["arrival_priority"] = row_dict(arrival) if arrival else None
                    open_task = db.execute("SELECT id,status,task_type,assignee FROM housekeeping_tasks WHERE room_number=? AND status NOT IN ('Ready','Cancelled') ORDER BY id DESC LIMIT 1", (item["room_number"],)).fetchone()
                    item["open_task"] = row_dict(open_task) if open_task else None
                    if role in ("housekeeping", "engineering"):
                        item.pop("guest_name", None); item.pop("next_arrival", None)
                        if role == "housekeeping" and arrival: item["arrival_priority"] = {"arrival_time":arrival["arrival_time"]}
                        else: item["arrival_priority"] = None
                    rooms.append(item)
                return self.send_json(rooms)
        self.send_json({"error": "Not found"}, 404)

    def do_POST(self) -> None:
        try:
            parsed_path = urlparse(self.path).path
            if self.auth_api(parsed_path): return
            if parsed_path == "/api/webhooks/razorpay":
                length=int(self.headers.get("Content-Length","0")); raw=self.rfile.read(min(length,1_000_000))
                secret=os.getenv("RAZORPAY_WEBHOOK_SECRET",""); signature=self.headers.get("X-Razorpay-Signature","")
                expected=hmac.new(secret.encode(),raw,hashlib.sha256).hexdigest() if secret else ""
                if not secret or not hmac.compare_digest(signature,expected): return self.send_json({"error":"Invalid webhook signature"},401)
                event=json.loads(raw or b"{}"); payment=(event.get("payload",{}).get("payment",{}).get("entity",{}))
                order_id=payment.get("order_id"); payment_id=payment.get("id")
                if event.get("event") not in ("payment.captured","payment.failed") or not order_id: return self.send_json({"ok":True,"ignored":True})
                with connect() as db:
                    order=db.execute("SELECT * FROM payment_orders WHERE provider_order_id=?",(order_id,)).fetchone()
                    if not order: return self.send_json({"error":"Order not found"},404)
                    status="Captured" if event["event"]=="payment.captured" else "Failed"
                    db.execute("UPDATE payment_orders SET status=?,provider_payment_id=? WHERE id=?",(status,payment_id,order["id"]))
                    db.execute("UPDATE payments SET status=? WHERE reference=?",(status,payment_id))
                    if status=="Captured" and not db.execute("SELECT 1 FROM payments WHERE reference=?",(payment_id,)).fetchone():
                        db.execute("INSERT INTO payments(guest_room,method,amount,status,reference,created_at) VALUES(?,'Razorpay',?,'Captured',?,?)",(order["guest_room"],order["amount"],payment_id,now_iso()))
                return self.send_json({"ok":True})
            if parsed_path == "/api/integrations/meter":
                expected = os.getenv("HMS_METER_TOKEN", "")
                supplied = self.headers.get("Authorization", "").removeprefix("Bearer ")
                if not expected or not hmac.compare_digest(supplied, expected): return self.send_json({"error":"Invalid or unconfigured meter token"}, 401)
                data = self.read_json(); required = ("external_id", "resource", "quantity", "unit")
                self.require(data, required); quantity = float(data["quantity"])
                if quantity < 0: raise ValueError("Quantity must be zero or greater")
                with connect() as db:
                    cur = db.execute("INSERT INTO resource_readings(room_number,resource,reading_type,quantity,unit,cost,recorded_at,note,external_id) VALUES(?,?,'actual',?,?,?, ?,?,?) ON CONFLICT(external_id) DO NOTHING", (data.get("room_number",""),data["resource"],quantity,data["unit"],float(data.get("cost",0) or 0),data.get("recorded_at") or now_iso(),data.get("note","Automatic meter reading"),data["external_id"]))
                    row = db.execute("SELECT * FROM resource_readings WHERE external_id=?", (data["external_id"],)).fetchone()
                    return self.send_json({"reading":row_dict(row),"created":cur.rowcount > 0}, 201 if cur.rowcount else 200)
            user = self.current_user() if parsed_path == "/api/guest-request" else self.require_auth(parsed_path, "POST")
            if parsed_path != "/api/guest-request" and not user: return
            if parsed_path.startswith("/api/users") and user.get("role") != "admin": return self.send_json({"error":"Administrator role required"}, 403)
            if parsed_path == "/api/payments/create-order":
                data=self.read_json(); self.require(data,("guest","amount")); amount=int(data["amount"])
                if amount<=0: raise ValueError("Payment must be greater than zero")
                key_id,key_secret=os.getenv("RAZORPAY_KEY_ID"),os.getenv("RAZORPAY_KEY_SECRET")
                if not (key_id and key_secret): return self.send_json({"error":"Online payment is not configured. Add Razorpay credentials to the server environment."},503)
                payload=json.dumps({"amount":amount*100,"currency":data.get("currency","INR"),"receipt":f"hms-{int(time.time())}","notes":{"guest_room":data["guest"]}}).encode()
                auth=base64.b64encode(f"{key_id}:{key_secret}".encode()).decode()
                req=urllib.request.Request("https://api.razorpay.com/v1/orders",data=payload,headers={"Authorization":"Basic "+auth,"Content-Type":"application/json"},method="POST")
                try:
                    with urllib.request.urlopen(req,timeout=20) as response: order=json.loads(response.read())
                except urllib.error.HTTPError as exc: return self.send_json({"error":f"Razorpay order request failed ({exc.code})"},502)
                with connect() as db:
                    cur=db.execute("INSERT INTO payment_orders(guest_room,amount,currency,provider_order_id,status,created_at) VALUES(?,?,?,?, 'Pending',?)",(data["guest"],amount,data.get("currency","INR"),order["id"],now_iso()))
                return self.send_json({"id":cur.lastrowid,"order_id":order["id"],"amount":order["amount"],"currency":order["currency"],"key_id":key_id,"guest":data["guest"]},201)
            if parsed_path == "/api/payments/verify":
                data=self.read_json(); self.require(data,("razorpay_order_id","razorpay_payment_id","razorpay_signature")); secret=os.getenv("RAZORPAY_KEY_SECRET","")
                if not secret: return self.send_json({"error":"Razorpay is not configured"},503)
                expected=hmac.new(secret.encode(),f"{data['razorpay_order_id']}|{data['razorpay_payment_id']}".encode(),hashlib.sha256).hexdigest()
                if not hmac.compare_digest(expected,data["razorpay_signature"]): return self.send_json({"error":"Payment signature verification failed"},400)
                key_id=os.getenv("RAZORPAY_KEY_ID",""); auth=base64.b64encode(f"{key_id}:{secret}".encode()).decode()
                payment_req=urllib.request.Request(f"https://api.razorpay.com/v1/payments/{urllib.parse.quote(data['razorpay_payment_id'])}",headers={"Authorization":"Basic "+auth})
                try:
                    with urllib.request.urlopen(payment_req,timeout=20) as response: payment_info=json.loads(response.read())
                except (urllib.error.HTTPError,urllib.error.URLError) as exc: return self.send_json({"error":"Could not verify payment status with Razorpay"},502)
                with connect() as db:
                    order=db.execute("SELECT * FROM payment_orders WHERE provider_order_id=?",(data["razorpay_order_id"],)).fetchone()
                    if not order: return self.send_json({"error":"Payment order not found"},404)
                    if order["status"]=="Captured": return self.send_json({"status":"Captured","id":order["id"]})
                    if payment_info.get("order_id")!=order["provider_order_id"] or int(payment_info.get("amount",0))!=order["amount"]*100 or payment_info.get("currency")!=order["currency"]:
                        return self.send_json({"error":"Payment details do not match this order"},400)
                    payment_status="Captured" if payment_info.get("status")=="captured" else "Authorized" if payment_info.get("status")=="authorized" else "Failed"
                    db.execute("UPDATE payment_orders SET status=?,provider_payment_id=? WHERE id=?",(payment_status,data["razorpay_payment_id"],order["id"]))
                    cur=db.execute("INSERT INTO payments(guest_room,method,amount,status,reference,created_at) VALUES(?,'Razorpay',?,?,?,?)",(order["guest_room"],order["amount"],payment_status,data["razorpay_payment_id"],now_iso()))
                    return self.send_json({"status":payment_status,"id":cur.lastrowid},201)
            data = self.read_json()
            with connect() as db:
                if parsed_path == "/api/users":
                    self.require(data, ("username","name","role","password"))
                    if data["role"] not in ROLES or len(data["password"]) < 12: raise ValueError("Choose a valid role and a password of at least 12 characters")
                    staff_id = data.get("staff_id") or None
                    if data["role"] in ("front_desk", "housekeeping", "engineering", "finance"):
                        if not staff_id: raise ValueError("Select the staff member this login belongs to")
                        employee = db.execute("SELECT id,name,department FROM staff WHERE id=? AND active=1", (int(staff_id),)).fetchone()
                        if not employee: raise ValueError("Select an active staff member")
                        expected_department = {"front_desk":"Front desk", "housekeeping":"Housekeeping", "engineering":"Engineering", "finance":"Finance"}[data["role"]]
                        if not department_matches(expected_department, employee["department"]): raise ValueError(f"The selected staff member is not in {expected_department}")
                        data["name"] = employee["name"]
                    salt, hashed = password_hash(data["password"])
                    cur = db.execute("INSERT INTO app_users(username,name,role,salt,password_hash,created_at,staff_id) VALUES(?,?,?,?,?,?,?)", (data["username"].strip().lower(),data["name"].strip(),data["role"],salt,hashed,now_iso(),staff_id))
                    return self.send_json({"id":cur.lastrowid,"username":data["username"],"name":data["name"],"role":data["role"],"active":1},201)
                if self.path == "/api/reservations":
                    required = ("name", "email", "room", "arrival", "departure", "channel")
                    self.require(data, required)
                    arrival, departure = date.fromisoformat(data["arrival"]), date.fromisoformat(data["departure"])
                    if departure <= arrival:
                        raise ValueError("Departure must be after arrival")
                    room_number = str(data.get("room_number", "")).strip()
                    availability_sql = """SELECT r.room_number FROM rooms r WHERE r.room_type=? AND r.status<>'out_of_order'
                      AND NOT EXISTS(SELECT 1 FROM reservations b WHERE b.room_number=r.room_number AND b.status NOT IN ('Cancelled','Departed')
                      AND b.arrival_date<? AND b.departure_date>?) ORDER BY r.room_number LIMIT 1"""
                    if room_number:
                        available = db.execute(availability_sql.replace("ORDER BY r.room_number LIMIT 1", "AND r.room_number=? LIMIT 1"), (data["room"], departure.isoformat(), arrival.isoformat(), room_number)).fetchone()
                    else:
                        available = db.execute(availability_sql, (data["room"], departure.isoformat(), arrival.isoformat())).fetchone()
                    if not available:
                        raise ValueError("No matching room is available for those dates")
                    room_number = available[0]
                    initials = "".join(p[0] for p in data["name"].split() if p)[:2].upper()
                    stay = f"{arrival.strftime('%d %b')}–{departure.strftime('%d %b')}"
                    colors = ("av-green", "av-lilac", "av-peach", "av-blue")
                    color = colors[db.execute("SELECT COUNT(*) FROM reservations").fetchone()[0] % len(colors)]
                    rates = {"Classic Queen": 6900, "Deluxe King": 7450, "Garden Suite": 14350, "Terrace Suite": 19200}
                    amount = int(data.get("amount") or rates.get(data["room"], 7450) * (departure-arrival).days)
                    status = "Arriving" if arrival == date.today() else "Expected"
                    created = now_iso()
                    cur = db.execute("""INSERT INTO reservations(guest_name,email,room_number,room_type,status,arrival_time,channel,stay,amount,initials,color,created_at,arrival_date,departure_date,adults,children,preferences,updated_at)
                      VALUES(?,?,?,?,?,'To confirm',?,?,?,?,?,?,?,?,?,?,?,?)""", (data["name"].strip(), data["email"].strip(), room_number, data["room"], status, data["channel"], stay, amount, initials, color, created, arrival.isoformat(), departure.isoformat(), int(data.get("adults",1)), int(data.get("children",0)), data.get("notes", ""), created))
                    db.execute("INSERT OR IGNORE INTO guest_profiles(name,email,phone,language,preferences,created_at) VALUES(?,?,?,?,?,?)",
                               (data["name"].strip(), data["email"].strip(), data.get("phone", ""), data.get("language", "English"), data.get("notes", ""), created))
                    record_audit(db, "created", "reservation", cur.lastrowid, data["name"])
                    db.commit()
                    return self.send_json(row_dict(db.execute("SELECT * FROM reservations WHERE id=?", (cur.lastrowid,)).fetchone()), 201)
                if self.path in ("/api/requests", "/api/guest-request"):
                    self.require(data, ("guest", "room", "title", "type", "priority"))
                    initials = "".join(p[0] for p in data["guest"].split() if p)[:2].upper()
                    cur = db.execute("""INSERT INTO guest_requests(guest_name,room_number,title,detail,department,priority,initials,color,created_at,assignee,channel)
                      VALUES(?,?,?,?,?,?,?,'av-green',?,?,?)""", (data["guest"], data["room"], data["title"], data.get("detail", ""), data["type"], data["priority"], initials, now_iso(), "" if self.path == "/api/guest-request" else data.get("assignee", ""), data.get("channel", "Front desk")))
                    if department_matches(data["type"], "Housekeeping"):
                        task = db.execute("INSERT INTO housekeeping_tasks(room_number,task_type,assignee,due_time,priority,notes,status,created_at) VALUES(?,?,?,'',?,?,?,?)",
                                   (data["room"], "Guest request: " + data["title"], "", data["priority"], data.get("detail", ""), "Unassigned", now_iso()))
                        db.execute("UPDATE guest_requests SET housekeeping_task_id=? WHERE id=?", (task.lastrowid, cur.lastrowid))
                    if department_matches(data["type"], "Engineering"):
                        code = f"ENG-{249 + db.execute('SELECT COUNT(*) FROM engineering_tickets').fetchone()[0]:04d}"
                        db.execute("INSERT INTO engineering_tickets(ticket_code,title,location,detail,department,priority,status,deadline,created_at,guest_request_id) VALUES(?,?,?,?,?,?,?,'SLA starts on assignment',?,?)",
                                   (code, data["title"], "Room " + data["room"], data.get("detail", ""), "Facilities", data["priority"], "Urgent" if data["priority"] == "Urgent" else "In progress", now_iso(), cur.lastrowid))
                    record_audit(db, "created", "guest_request", cur.lastrowid, data["title"])
                    db.commit()
                    return self.send_json(row_dict(db.execute("SELECT * FROM guest_requests WHERE id=?", (cur.lastrowid,)).fetchone()), 201)
                if self.path == "/api/tickets":
                    self.require(data, ("title", "room", "department", "priority"))
                    code = f"ENG-{249 + db.execute('SELECT COUNT(*) FROM engineering_tickets').fetchone()[0]:04d}"
                    status = "Urgent" if data["priority"] == "Urgent" else "In progress"
                    cur = db.execute("""INSERT INTO engineering_tickets(ticket_code,title,location,detail,department,vendor,priority,status,deadline,created_at,housekeeping_task_id)
                      VALUES(?,?,?,?,?,'Unassigned',?,?, 'SLA starts on assignment',?,?)""", (code, data["title"], data["room"], data.get("detail", ""), data["department"], data["priority"], status, now_iso(), data.get("task_id")))
                    record_audit(db, "created", "engineering_ticket", cur.lastrowid, code)
                    db.commit()
                    return self.send_json(row_dict(db.execute("SELECT * FROM engineering_tickets WHERE id=?", (cur.lastrowid,)).fetchone()), 201)
                if self.path == "/api/ledger":
                    self.require(data, ("guest", "amount", "type"))
                    amount = int(data["amount"])
                    if amount <= 0:
                        raise ValueError("Amount must be greater than zero")
                    code = f"FOL-{8422 + db.execute('SELECT COUNT(*) FROM folio_entries').fetchone()[0]}"
                    cur = db.execute("""INSERT INTO folio_entries(entry_code,guest_room,charge_type,posted_by,amount,description,created_at)
                      VALUES(?,?,?,'Amara Mehta',?,?,?)""", (code, data["guest"], data["type"], amount, data.get("notes", ""), now_iso()))
                    record_audit(db, "posted", "folio_entry", cur.lastrowid, f"{code} {amount}")
                    db.commit()
                    return self.send_json(row_dict(db.execute("SELECT * FROM folio_entries WHERE id=?", (cur.lastrowid,)).fetchone()), 201)
                if self.path == "/api/housekeeping":
                    self.require(data, ("room", "type", "priority"))
                    task_status = "Assigned" if data.get("assignee", "").strip() else "Unassigned"
                    cur = db.execute("INSERT INTO housekeeping_tasks(room_number,task_type,assignee,due_time,priority,notes,status,created_at) VALUES(?,?,?,?,?,?,?,?)",
                                     (data["room"], data["type"], data.get("assignee", ""), data.get("due", ""), data["priority"], data.get("notes", ""), task_status, now_iso()))
                    room_status = "dirty" if data["type"] in ("Checkout clean", "Deep clean") else "occupied"
                    db.execute("UPDATE rooms SET status=?,updated_at=? WHERE room_number=?", (room_status, now_iso(), data["room"]))
                    record_audit(db, "created", "housekeeping_task", cur.lastrowid, data["room"])
                    db.commit()
                    return self.send_json(row_dict(db.execute("SELECT * FROM housekeeping_tasks WHERE id=?", (cur.lastrowid,)).fetchone()), 201)
                if self.path == "/api/inspections":
                    if user.get("role") not in ("admin", "manager"):
                        return self.send_json({"error":"Room release approval requires a manager"},403)
                    self.require(data, ("task_id", "checklist", "result"))
                    task = db.execute("SELECT * FROM housekeeping_tasks WHERE id=?", (data["task_id"],)).fetchone()
                    if not task or task["status"] != "Inspection":
                        raise ValueError("Task must be in inspection status before it can be approved")
                    checklist = data["checklist"]
                    keys = ("linen", "bathroom", "surfaces", "safety")
                    passed = data["result"] == "passed" and all(checklist.get(k) is True for k in keys)
                    result = "Passed" if passed else "Rework required"
                    cur = db.execute("INSERT INTO room_inspections(task_id,room_number,inspector,result,checklist_json,notes,created_at) VALUES(?,?,?,?,?,?,?)",
                                     (task["id"], task["room_number"], data.get("inspector", "Amara Mehta"), result, json.dumps(checklist), data.get("notes", ""), now_iso()))
                    task_status, room_status = ("Ready", "ready") if passed else ("Needs rework", "cleaning")
                    db.execute("UPDATE housekeeping_tasks SET status=?,updated_at=? WHERE id=?", (task_status, now_iso(), task["id"]))
                    db.execute("UPDATE rooms SET status=?,updated_at=? WHERE room_number=?", (room_status, now_iso(), task["room_number"]))
                    record_audit(db, "approved_room_ready" if passed else "returned_for_rework", "room_inspection", cur.lastrowid, task["room_number"])
                    db.commit()
                    return self.send_json(row_dict(db.execute("SELECT * FROM room_inspections WHERE id=?", (cur.lastrowid,)).fetchone()), 201)
                if self.path == "/api/shifts":
                    self.require(data, ("name", "department", "start", "end"))
                    cur = db.execute("INSERT INTO team_shifts(staff_name,department,start_time,end_time,created_at) VALUES(?,?,?,?,?)",
                                     (data["name"], data["department"], data["start"], data["end"], now_iso()))
                    record_audit(db, "assigned", "team_shift", cur.lastrowid, data["name"])
                    db.commit()
                    return self.send_json(row_dict(db.execute("SELECT * FROM team_shifts WHERE id=?", (cur.lastrowid,)).fetchone()), 201)
                if self.path == "/api/messages":
                    self.require(data, ("guest", "message", "channel"))
                    status, reference = "Queued", ""
                    if data["channel"] in ("SMS", "WhatsApp"):
                        recipient=str(data.get("phone", "")).strip()
                        if not recipient:
                            profile=db.execute("SELECT phone FROM guest_profiles WHERE lower(name)=lower(?) AND phone<>'' ORDER BY id DESC LIMIT 1",(data["guest"],)).fetchone()
                            recipient=profile[0] if profile else ""
                        if not recipient: raise ValueError("Add the guest's international-format phone number before sending")
                        try:
                            status,reference=provider_send(data["channel"],recipient,data["message"])
                        except ValueError as exc:
                            cur=db.execute("INSERT INTO guest_messages(guest_name,room_number,channel,direction,message,status,created_at) VALUES(?,?,?,?,?,'Failed',?)",(data["guest"],data.get("room",""),data["channel"],"Outbound",data["message"],now_iso()))
                            record_audit(db,"message_failed","guest_message",cur.lastrowid,data["channel"])
                            db.commit()
                            return self.send_json({"error":str(exc),"message_id":cur.lastrowid},502)
                    cur = db.execute("INSERT INTO guest_messages(guest_name,room_number,channel,direction,message,status,created_at) VALUES(?,?,?,?,?,?,?)",
                                     (data["guest"], data.get("room", ""), data["channel"], "Outbound", data["message"], status, now_iso()))
                    record_audit(db, "message_sent" if status=="Sent" else "message_"+status.lower(), "guest_message", cur.lastrowid, f"{data['channel']} {reference}".strip())
                    db.commit()
                    return self.send_json(row_dict(db.execute("SELECT * FROM guest_messages WHERE id=?", (cur.lastrowid,)).fetchone()), 201)
                if self.path == "/api/feedback":
                    self.require(data, ("guest", "rating"))
                    rating = int(data["rating"])
                    if not 1 <= rating <= 5:
                        raise ValueError("Rating must be from 1 to 5")
                    cur = db.execute("INSERT INTO guest_feedback(guest_name,room_number,rating,comment,source,created_at) VALUES(?,?,?,?,?,?)",
                                     (data["guest"], data.get("room", ""), rating, data.get("comment", ""), data.get("source", "In stay"), now_iso()))
                    record_audit(db, "feedback_recorded", "guest_feedback", cur.lastrowid, str(rating))
                    db.commit()
                    return self.send_json(row_dict(db.execute("SELECT * FROM guest_feedback WHERE id=?", (cur.lastrowid,)).fetchone()), 201)
                if self.path == "/api/payments":
                    self.require(data, ("guest", "method", "amount"))
                    amount = int(data["amount"])
                    if amount <= 0:
                        raise ValueError("Payment must be greater than zero")
                    code = f"PAY-{3000 + db.execute('SELECT COUNT(*) FROM payments').fetchone()[0] + 1}"
                    cur = db.execute("INSERT INTO payments(guest_room,method,amount,status,reference,created_at) VALUES(?,?,?,'Captured',?,?)",
                                     (data["guest"], data["method"], amount, code, now_iso()))
                    record_audit(db, "payment_recorded", "payment", cur.lastrowid, f"{code} {amount}")
                    db.commit()
                    return self.send_json(row_dict(db.execute("SELECT * FROM payments WHERE id=?", (cur.lastrowid,)).fetchone()), 201)
                if self.path == "/api/staff":
                    self.require(data, ("name", "department", "role"))
                    if db.execute("SELECT 1 FROM staff WHERE active=1 AND lower(trim(name))=lower(trim(?)) AND lower(trim(department))=lower(trim(?)) LIMIT 1", (data["name"],data["department"])).fetchone():
                        raise ValueError("An active team member with that name and department already exists")
                    cur = db.execute("INSERT INTO staff(name,department,role,phone,email,created_at,skills) VALUES(?,?,?,?,?,?,?)",
                                     (data["name"], data["department"], data["role"], data.get("phone", ""), data.get("email", ""), now_iso(), data.get("skills", "")))
                    record_audit(db, "staff_added", "staff", cur.lastrowid, data["name"])
                    db.commit()
                    return self.send_json(row_dict(db.execute("SELECT * FROM staff WHERE id=?", (cur.lastrowid,)).fetchone()), 201)
                if self.path == "/api/preferences":
                    self.require(data, ("name", "email", "consent"))
                    consent = data.get("consent") is True
                    created = now_iso()
                    db.execute("""INSERT INTO guest_profiles(name,email,phone,language,preferences,created_at,preferences_consent,accessible_room,consent_updated_at)
                      VALUES(?,?,?,?,?,?,?,?,?) ON CONFLICT(email) DO UPDATE SET name=excluded.name,phone=excluded.phone,language=excluded.language,
                      preferences=CASE WHEN excluded.preferences_consent=1 THEN excluded.preferences ELSE '' END,
                      preferences_consent=excluded.preferences_consent,accessible_room=excluded.accessible_room,consent_updated_at=excluded.consent_updated_at""",
                      (data["name"], data["email"], data.get("phone", ""), data.get("language", "English"), data.get("preferences", "") if consent else "", created, int(consent), int(consent and data.get("accessible_room") is True), created))
                    profile = db.execute("SELECT * FROM guest_profiles WHERE lower(email)=lower(?)", (data["email"],)).fetchone()
                    record_audit(db, "guest_preferences_consent" if consent else "guest_preferences_withdrawn", "guest_profile", profile["id"], "consent=" + str(consent))
                    db.commit()
                    return self.send_json(row_dict(profile), 201)
                if self.path == "/api/resources":
                    self.require(data, ("resource", "quantity", "unit"))
                    quantity = float(data["quantity"]); cost = float(data.get("cost", 0) or 0)
                    if quantity < 0 or cost < 0:
                        raise ValueError("Quantity and cost must be zero or greater")
                    reading_type = data.get("reading_type", "actual")
                    if reading_type not in ("actual", "baseline"):
                        raise ValueError("Reading type must be actual or baseline")
                    cur = db.execute("INSERT INTO resource_readings(room_number,resource,reading_type,quantity,unit,cost,recorded_at,note) VALUES(?,?,?,?,?,?,?,?)",
                                     (data.get("room_number", ""), data["resource"], reading_type, quantity, data["unit"], cost, now_iso(), data.get("note", "")))
                    record_audit(db, "resource_reading_recorded", "resource_reading", cur.lastrowid, data["resource"])
                    db.commit()
                    return self.send_json(row_dict(db.execute("SELECT * FROM resource_readings WHERE id=?", (cur.lastrowid,)).fetchone()), 201)
                if self.path == "/api/vendors":
                    self.require(data, ("name", "category"))
                    cur = db.execute("INSERT INTO vendors(name,category,contact,phone,sla_hours,created_at) VALUES(?,?,?,?,?,?)",
                                     (data["name"], data["category"], data.get("contact", ""), data.get("phone", ""), int(data.get("sla_hours",24)), now_iso()))
                    record_audit(db, "vendor_added", "vendor", cur.lastrowid, data["name"])
                    db.commit()
                    return self.send_json(row_dict(db.execute("SELECT * FROM vendors WHERE id=?", (cur.lastrowid,)).fetchone()), 201)
                if self.path == "/api/assets":
                    self.require(data, ("name", "category", "location"))
                    cur = db.execute("INSERT INTO assets(name,category,location,vendor_id,serial_number,status,last_service,next_service,created_at) VALUES(?,?,?,?,?,'Operational',?,?,?)",
                                     (data["name"], data["category"], data["location"], data.get("vendor_id") or None, data.get("serial_number", ""), data.get("last_service", ""), data.get("next_service", ""), now_iso()))
                    record_audit(db, "asset_added", "asset", cur.lastrowid, data["name"])
                    db.commit()
                    return self.send_json(row_dict(db.execute("SELECT * FROM assets WHERE id=?", (cur.lastrowid,)).fetchone()), 201)
            self.send_json({"error": "Not found"}, 404)
        except (ValueError, TypeError, KeyError) as exc:
            self.send_json({"error": str(exc)}, 400)
        except sqlite3.IntegrityError as exc:
            self.send_json({"error": f"Database constraint failed: {exc}"}, 409)

    @staticmethod
    def require(data: dict, fields: tuple[str, ...]) -> None:
        missing = [k for k in fields if not str(data.get(k, "")).strip()]
        if missing:
            raise ValueError("Required fields: " + ", ".join(missing))

    def do_PATCH(self) -> None:
        parsed_path = urlparse(self.path).path
        user = self.require_auth(parsed_path, "PATCH")
        if not user: return
        parts = self.path.strip("/").split("/")
        if len(parts) == 3 and parts[:2] == ["api", "users"]:
            if user.get("role") != "admin": return self.send_json({"error":"Administrator role required"},403)
            try:
                data=self.read_json(); user_id=int(parts[2])
                with connect() as db:
                    target=db.execute("SELECT * FROM app_users WHERE id=?",(user_id,)).fetchone()
                    if not target: return self.send_json({"error":"User not found"},404)
                    if "password" in data:
                        if len(str(data["password"]))<12: raise ValueError("Password must be at least 12 characters")
                        salt,hashed=password_hash(str(data["password"]))
                        db.execute("UPDATE app_users SET salt=?,password_hash=? WHERE id=?",(salt,hashed,user_id))
                    if "active" in data: db.execute("UPDATE app_users SET active=? WHERE id=?",(int(bool(data["active"])),user_id))
                    if "role" in data:
                        if data["role"] not in ROLES: raise ValueError("Unknown role")
                        if data["role"] in ("front_desk", "housekeeping", "engineering", "finance"):
                            linked = db.execute("SELECT department FROM staff WHERE id=? AND active=1", (target["staff_id"],)).fetchone() if target["staff_id"] else None
                            expected = {"front_desk":"Front desk", "housekeeping":"Housekeeping", "engineering":"Engineering", "finance":"Finance"}[data["role"]]
                            if not linked or not department_matches(expected, linked["department"]): raise ValueError(f"Link this account to an active {expected} staff member before changing its role")
                        if (target["id"] == user.get("id") or target["username"] == user.get("username")) and data["role"] != "admin": raise ValueError("You cannot remove your own administrator role")
                        db.execute("UPDATE app_users SET role=? WHERE id=?",(data["role"],user_id))
                    updated=db.execute("SELECT id,username,name,role,active,created_at FROM app_users WHERE id=?",(user_id,)).fetchone()
                for token, (session_user, _) in list(SESSIONS.items()):
                    if session_user.get("id") == user_id:
                        SESSIONS.pop(token, None)
                return self.send_json(dict(updated))
            except (ValueError,TypeError) as exc:
                return self.send_json({"error":str(exc)},400)
        if self.path == "/api/settings":
            try:
                data = self.read_json()
                with connect() as db:
                    db.execute("UPDATE property_settings SET property_name=?,currency=?,timezone=?,tax_percent=?,updated_at=? WHERE id=1",
                               (data.get("property_name", "The Slate House"), data.get("currency", "INR"), data.get("timezone", "Asia/Kolkata"), float(data.get("tax_percent",12)), now_iso()))
                    record_audit(db, "settings_updated", "property", 1, data.get("property_name", ""))
                    db.commit()
                    return self.send_json(row_dict(db.execute("SELECT * FROM property_settings WHERE id=1").fetchone()))
            except (ValueError, TypeError) as exc:
                return self.send_json({"error": str(exc)}, 400)
        if len(parts) != 3 or parts[0] != "api" or parts[1] not in ("requests", "tickets", "reservations", "housekeeping", "rooms", "ledger", "shifts", "staff", "assets", "vendors", "messages"):
            return self.send_json({"error": "Not found"}, 404)
        try:
            entity_id = parts[2] if parts[1] == "rooms" else int(parts[2])
            data = self.read_json()
            audit_details = ""
            with connect() as db:
                if parts[1] == "requests":
                    action = data.get("action")
                    request_row = db.execute("SELECT * FROM guest_requests WHERE id=?", (entity_id,)).fetchone()
                    if not request_row: return self.send_json({"error":"Guest request not found"},404)
                    if user.get("role") == "housekeeping" and not department_matches("Housekeeping", request_row["department"]):
                        return self.send_json({"error":"Housekeeping can only access housekeeping requests"},403)
                    if action == "resolve":
                        elapsed = max(0, int((datetime.now(timezone.utc)-datetime.fromisoformat(request_row["created_at"])).total_seconds()/60))
                        cur = db.execute("UPDATE guest_requests SET status='Resolved',resolved_at=?,response_minutes=? WHERE id=? AND status='Open'", (now_iso(), elapsed, entity_id))
                        event = "resolved"
                    elif action == "assign":
                        assignee = str(data.get("assignee", "")).strip()
                        staff_id = data.get("staff_id")
                        request_row = db.execute("SELECT * FROM guest_requests WHERE id=? AND status='Open'", (entity_id,)).fetchone()
                        if not request_row: return self.send_json({"error":"Open guest request not found"},404)
                        if staff_id or assignee:
                            employee = db.execute("SELECT id,name,department FROM staff WHERE active=1 AND id=?", (int(staff_id),)).fetchone() if staff_id else db.execute("SELECT id,name,department FROM staff WHERE active=1 AND lower(name)=lower(?) ORDER BY id LIMIT 1", (assignee,)).fetchone()
                            if not employee: raise ValueError("Choose an active team member from the staff directory")
                            if not department_matches(request_row["department"], employee["department"]):
                                raise ValueError(f"{employee['name']} is not in the {request_row['department']} department")
                            assignee = employee["name"]
                        cur = db.execute("UPDATE guest_requests SET assignee=? WHERE id=? AND status='Open'", (assignee, entity_id))
                        if request_row["housekeeping_task_id"]:
                            db.execute("UPDATE housekeeping_tasks SET assignee=?,status=CASE WHEN ?='' THEN 'Unassigned' WHEN status='Unassigned' THEN 'Assigned' ELSE status END,updated_at=? WHERE id=?",
                                       (assignee, assignee, now_iso(), request_row["housekeeping_task_id"]))
                        if department_matches(request_row["department"], "Engineering"):
                            db.execute("UPDATE engineering_tickets SET assigned_to=? WHERE guest_request_id=?", (assignee, entity_id))
                        audit_details = f"department={request_row['department']}; assignee={assignee or 'Unassigned'}"
                        event = "assigned"
                    else:
                        raise ValueError("Action must be resolve or assign")
                    table, entity = "guest_requests", "guest_request"
                elif parts[1] == "reservations":
                    action = data.get("action")
                    transitions = {"check-in": ("In-house", "checked_in", ("Arriving", "Expected")), "check-out": ("Departed", "checked_out", ("In-house",)), "cancel": ("Cancelled", "cancelled", ("Expected", "Arriving"))}
                    if action == "update":
                        booking = db.execute("SELECT * FROM reservations WHERE id=?", (entity_id,)).fetchone()
                        if not booking:
                            return self.send_json({"error":"Reservation not found"},404)
                        arrival=data.get("arrival_date",booking["arrival_date"]); departure=data.get("departure_date",booking["departure_date"])
                        if date.fromisoformat(departure)<=date.fromisoformat(arrival):
                            raise ValueError("Departure must be after arrival")
                        cur=db.execute("UPDATE reservations SET arrival_date=?,departure_date=?,preferences=?,updated_at=? WHERE id=? AND status NOT IN ('Cancelled','Departed')",
                          (arrival,departure,data.get("preferences",booking["preferences"]),now_iso(),entity_id))
                        status,event,allowed=booking["status"],"updated",()
                    elif action in transitions:
                        status, event, allowed = transitions[action]
                        placeholders = ",".join("?" for _ in allowed)
                        cur = db.execute(f"UPDATE reservations SET status=?,cancelled_at=?,updated_at=? WHERE id=? AND status IN ({placeholders})",
                          (status, now_iso() if action=="cancel" else None, now_iso(), entity_id, *allowed))
                    else:
                        raise ValueError("Action must be check-in, check-out, cancel, or update")
                    if cur.rowcount:
                        stay = db.execute("SELECT room_number,guest_name FROM reservations WHERE id=?", (entity_id,)).fetchone()
                        if stay and stay["room_number"]:
                            if action in ("check-in","check-out"):
                                room_status = "occupied" if action == "check-in" else "dirty"
                                guest = stay["guest_name"] if action == "check-in" else ""
                                db.execute("UPDATE rooms SET status=?,guest_name=?,updated_at=? WHERE room_number=?", (room_status, guest, now_iso(), stay["room_number"]))
                            elif action=="cancel":
                                db.execute("UPDATE rooms SET next_arrival='',updated_at=? WHERE room_number=? AND status<>'occupied'",(now_iso(),stay["room_number"]))
                    table, entity = "reservations", "reservation"
                elif parts[1] == "housekeeping":
                    action = data.get("action")
                    task = db.execute("SELECT * FROM housekeeping_tasks WHERE id=?", (entity_id,)).fetchone()
                    if not task:
                        return self.send_json({"error": "Task not found"}, 404)
                    staff_name = user.get("staff_name") or user.get("name", "")
                    if user.get("role") == "housekeeping" and user.get("staff_id") and task["assignee"] not in (staff_name, "", "Unassigned"):
                        return self.send_json({"error":"You can only update tasks assigned to you or still unassigned"},403)
                    if action == "assign":
                        if user.get("role") == "housekeeping": return self.send_json({"error":"Only a manager can assign housekeeping tasks"},403)
                        assignee = str(data.get("assignee", "")).strip()
                        if not assignee:
                            raise ValueError("Choose a team member to assign this task")
                        cur = db.execute("UPDATE housekeeping_tasks SET assignee=?,priority=?,status=CASE WHEN status='Unassigned' THEN 'Assigned' ELSE status END,updated_at=? WHERE id=?",
                                         (assignee, data.get("priority", task["priority"]), now_iso(), entity_id))
                        event = "assigned"
                    elif action in ("start", "inspect"):
                        required_status = "Assigned" if action == "start" else "In progress"
                        next_status = "In progress" if action == "start" else "Inspection"
                        allowed_statuses = (required_status, "Needs rework") if action == "start" else (required_status,)
                        status_placeholders = ",".join("?" for _ in allowed_statuses)
                        cur = db.execute(f"UPDATE housekeeping_tasks SET status=?,updated_at=? WHERE id=? AND status IN ({status_placeholders})",
                                         (next_status, now_iso(), entity_id, *allowed_statuses))
                        if cur.rowcount:
                            room_status = "cleaning" if action == "start" else "inspection"
                            db.execute("UPDATE rooms SET status=?,updated_at=? WHERE room_number=?", (room_status, now_iso(), task["room_number"]))
                        event = "started" if action == "start" else "submitted_for_inspection"
                    elif action == "rework":
                        cur = db.execute("UPDATE housekeeping_tasks SET status='Needs rework',updated_at=? WHERE id=? AND status='Inspection'", (now_iso(), entity_id))
                        if cur.rowcount:
                            db.execute("UPDATE rooms SET status='cleaning',updated_at=? WHERE room_number=?", (now_iso(), task["room_number"]))
                        event = "returned_for_rework"
                    else:
                        raise ValueError("Action must be assign, start, inspect or rework")
                    if cur.rowcount == 0:
                        return self.send_json({"error": "Task cannot make that transition from its current status"}, 409)
                    record_audit(db, event, "housekeeping_task", entity_id, task["room_number"])
                    table, entity = "housekeeping_tasks", "housekeeping_task"
                elif parts[1] == "rooms":
                    status = data.get("status")
                    allowed = ("occupied", "dirty", "out_of_order")
                    if status not in allowed:
                        raise ValueError("Room status must be occupied, dirty, or out_of_order. Ready status requires an inspection.")
                    cur = db.execute("UPDATE rooms SET status=?,guest_name=?,next_arrival=?,updated_at=? WHERE room_number=?",
                                     (status, data.get("guest_name", ""), data.get("next_arrival", ""), now_iso(), entity_id))
                    if cur.rowcount == 0:
                        return self.send_json({"error": "Room not found"}, 404)
                    record_audit(db, "status_updated", "room", int(entity_id), status)
                    db.commit()
                    return self.send_json(row_dict(db.execute("SELECT * FROM rooms WHERE room_number=?", (entity_id,)).fetchone()))
                elif parts[1] == "ledger":
                    original=db.execute("SELECT * FROM folio_entries WHERE id=?",(entity_id,)).fetchone()
                    if not original: return self.send_json({"error":"Folio entry not found"},404)
                    if data.get("action")!="reverse": raise ValueError("Only an append-only reversal is supported")
                    reason=str(data.get("reason","")).strip()
                    if not reason: raise ValueError("A reversal reason is required")
                    if db.execute("SELECT 1 FROM folio_entries WHERE reversal_of=?",(entity_id,)).fetchone(): raise ValueError("This folio entry already has a reversal")
                    code=f"FOL-{8422+db.execute('SELECT COUNT(*) FROM folio_entries').fetchone()[0]}"
                    cur=db.execute("INSERT INTO folio_entries(entry_code,guest_room,charge_type,posted_by,amount,description,created_at,reversal_of,reservation_id,category) VALUES(?,?, 'Reversal','Amara Mehta',?,?,?,?,?,?)",
                      (code,original["guest_room"],-abs(original["amount"]),f"Reversal of {original['entry_code']}: {reason}",now_iso(),entity_id,original["reservation_id"],original["category"]))
                    event,table,entity="folio_reversed","folio_entries","folio_entry"
                elif parts[1] == "shifts":
                    cur=db.execute("UPDATE team_shifts SET staff_name=?,department=?,start_time=?,end_time=? WHERE id=?",
                      (data.get("staff_name",""),data.get("department",""),data.get("start_time",""),data.get("end_time",""),entity_id))
                    event,table,entity="shift_updated","team_shifts","team_shift"
                elif parts[1] == "staff":
                    cur=db.execute("UPDATE staff SET name=?,department=?,role=?,phone=?,email=?,active=? WHERE id=?",
                      (data.get("name",""),data.get("department",""),data.get("role",""),data.get("phone",""),data.get("email",""),int(data.get("active",1)),entity_id))
                    event,table,entity="staff_updated","staff","staff"
                elif parts[1] == "vendors":
                    cur=db.execute("UPDATE vendors SET name=?,category=?,contact=?,phone=?,sla_hours=?,status=? WHERE id=?",
                      (data.get("name",""),data.get("category",""),data.get("contact",""),data.get("phone",""),int(data.get("sla_hours",24)),data.get("status","Active"),entity_id))
                    event,table,entity="vendor_updated","vendors","vendor"
                elif parts[1] == "assets":
                    cur=db.execute("UPDATE assets SET name=?,category=?,location=?,vendor_id=?,serial_number=?,status=?,last_service=?,next_service=? WHERE id=?",
                      (data.get("name",""),data.get("category",""),data.get("location",""),data.get("vendor_id") or None,data.get("serial_number",""),data.get("status","Operational"),data.get("last_service",""),data.get("next_service",""),entity_id))
                    event,table,entity="asset_updated","assets","asset"
                elif parts[1] == "messages":
                    cur=db.execute("UPDATE guest_messages SET status=? WHERE id=?",(data.get("status","Read"),entity_id))
                    event,table,entity="message_status_updated","guest_messages","guest_message"
                else:
                    action = data.get("action")
                    if action == "resolve":
                        status="Resolved"; cur=db.execute("UPDATE engineering_tickets SET status=?,resolved_at=? WHERE id=?",(status,now_iso(),entity_id))
                    elif action == "start":
                        status="In progress"; cur=db.execute("UPDATE engineering_tickets SET status=?,resolved_at=NULL WHERE id=?",(status,entity_id))
                    elif action == "assign":
                        status="Assigned"; cur=db.execute("UPDATE engineering_tickets SET vendor=?,assigned_to=?,status=? WHERE id=?",(data.get("vendor","Unassigned"),data.get("assigned_to",""),status,entity_id))
                    elif action == "status":
                        status=data.get("status","Open"); cur=db.execute("UPDATE engineering_tickets SET status=?,resolved_at=? WHERE id=?",(status,now_iso() if status=="Resolved" else None,entity_id))
                    else: raise ValueError("Action must be resolve, start, assign, or status")
                    event, table, entity = status.lower().replace(" ", "_"), "engineering_tickets", "engineering_ticket"
                if cur.rowcount == 0:
                    return self.send_json({"error": "Record not found or already closed"}, 404)
                record_audit(db, event, entity, entity_id, audit_details)
                db.commit()
                return self.send_json(row_dict(db.execute(f"SELECT * FROM {table} WHERE id=?", (entity_id,)).fetchone()))
        except (ValueError, TypeError) as exc:
            self.send_json({"error": str(exc)}, 400)


def main() -> None:
    initialize()
    server = ThreadingHTTPServer((HOST, PORT), Handler)
    with connect() as db: needs_setup = db.execute("SELECT COUNT(*) FROM app_users").fetchone()[0] == 0
    if needs_setup and not os.getenv("HMS_SETUP_TOKEN"):
        server.setup_token = secrets.token_urlsafe(24)
        print(f"One-time HMS administrator setup token: {server.setup_token}")
    print(f"Commuone HMS available at http://{HOST}:{PORT}")
    print(f"SQLite database: {DB_PATH}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down HMS server.")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
