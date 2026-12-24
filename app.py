
from flask import Flask, render_template, request, jsonify, session, redirect, url_for, send_from_directory
import sqlite3
import secrets
import filetype
import zipfile
from datetime import datetime, timedelta
from functools import wraps
import os
from werkzeug.security import check_password_hash
from dotenv import load_dotenv
import requests

# تحميل متغيرات البيئة قبل قراءتها
load_dotenv()

TELEGRAM_BOT_TOKEN = os.getenv("TELEGRAM_BOT_TOKEN", "").strip()
TELEGRAM_CHAT_ID = os.getenv("TELEGRAM_CHAT_ID", "").strip()

def telegram_send_message(message):
    if not TELEGRAM_BOT_TOKEN or not TELEGRAM_CHAT_ID:
        app.logger.error("Telegram settings are missing.")
        return False

    try:
        url = f"https://api.telegram.org/bot{TELEGRAM_BOT_TOKEN}/sendMessage"
        response = requests.post(
            url,
            data={
                "chat_id": TELEGRAM_CHAT_ID,
                "text": message
            },
            timeout=20
        )
        response.raise_for_status()
        return response.json().get("ok", False)

    except Exception:
        app.logger.exception("Telegram message sending failed")
        return False


def telegram_send_file(file_path, caption="", method="sendDocument"):
    if not TELEGRAM_BOT_TOKEN or not TELEGRAM_CHAT_ID:
        app.logger.error("Telegram settings are missing.")
        return False

    try:
        url = (
            f"https://api.telegram.org/"
            f"bot{TELEGRAM_BOT_TOKEN}/{method}"
        )

        field = {
            "sendPhoto": "photo",
            "sendVideo": "video",
            "sendDocument": "document"
        }.get(method, "document")

        with open(file_path, "rb") as file:
            response = requests.post(
                url,
                data={
                    "chat_id": TELEGRAM_CHAT_ID,
                    "caption": caption[:1000]
                },
                files={field: file},
                timeout=120
            )

        response.raise_for_status()
        return response.json().get("ok", False)

    except Exception:
        app.logger.exception("Telegram file sending failed")
        return False

def telegram_send_location(latitude, longitude, message=""):
    if not TELEGRAM_BOT_TOKEN or not TELEGRAM_CHAT_ID:
        app.logger.error("Telegram settings are missing.")
        return False

    try:
        # إرسال تفاصيل المهمة أولاً
        if message:
            telegram_send_message(message)

        # إرسال الموقع كنقطة جغرافية
        url = (
            f"https://api.telegram.org/"
            f"bot{TELEGRAM_BOT_TOKEN}/sendLocation"
        )

        response = requests.post(
            url,
            json={
                "chat_id": TELEGRAM_CHAT_ID,
                "latitude": float(latitude),
                "longitude": float(longitude)
            },
            timeout=20
        )

        response.raise_for_status()
        return response.json().get("ok", False)

    except Exception:
        app.logger.exception("Telegram location sending failed")
        return False
app = Flask(__name__)
@app.after_request
def add_security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = (
        "geolocation=(self), camera=(self), microphone=(self)"
    )
    return response

app.secret_key = os.getenv("SECRET_KEY")

if not app.secret_key:
    raise RuntimeError("SECRET_KEY غير موجود في ملف .env")
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.getenv("COOKIE_SECURE", "0") == "1",
    PERMANENT_SESSION_LIFETIME=timedelta(minutes=30)
)
from datetime import datetime, timedelta



DATABASE = "database.db"
UPLOAD_FOLDER = os.path.join(os.path.dirname(os.path.abspath(__file__)), "uploads")
MAX_CONTENT_LENGTH = 250 * 1024 * 1024  # 250 MB
app.config["UPLOAD_FOLDER"] = UPLOAD_FOLDER
app.config["MAX_CONTENT_LENGTH"] = MAX_CONTENT_LENGTH
ALLOWED_EXTENSIONS = {
    "png", "jpg", "jpeg", "webp",
    "mp4", "webm",
    "pdf", "doc", "docx",
    "xls", "xlsx", "txt"
    
}

def allowed_file(uploaded_file):
    filename = uploaded_file.filename or ""

    if "." not in filename:
        return False

    extension = filename.rsplit(".", 1)[1].lower()

    if extension not in ALLOWED_EXTENSIONS:
        return False

    stream = uploaded_file.stream
    original_position = stream.tell()

    try:
        stream.seek(0)
        header = stream.read(8192)
        stream.seek(0)

        if extension in {"jpg", "jpeg", "png", "webp", "pdf", "mp4", "webm"}:
            kind = filetype.guess(header)

            expected = {
                "jpg": "jpg",
                "jpeg": "jpg",
                "png": "png",
                "webp": "webp",
                "pdf": "pdf",
                "mp4": "mp4",
                "webm": "webm"
            }

            return kind is not None and kind.extension == expected[extension]

        if extension in {"doc", "xls"}:
            return header.startswith(
                bytes.fromhex("D0 CF 11 E0 A1 B1 1A E1")
            )

        if extension in {"docx", "xlsx"}:
            stream.seek(0)

            if not zipfile.is_zipfile(stream):
                return False

            with zipfile.ZipFile(stream) as archive:
                names = archive.namelist()

                if extension == "docx":
                    return (
                        "[Content_Types].xml" in names
                        and "word/document.xml" in names
                    )

                return (
                    "[Content_Types].xml" in names
                    and "xl/workbook.xml" in names
                )

        if extension == "txt":
            return b"\x00" not in header

        return False

    except Exception:
        return False

    finally:
        stream.seek(original_position)


# التحقق من تسجيل دخول المدير
def admin_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not session.get("admin_logged_in"):
            return jsonify({"message": "يجب تسجيل دخول المدير أولاً."}), 401

        return view(*args, **kwargs)

    return wrapped

# التحقق من رمز CSRF
def csrf_protect(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        token = session.get("csrf_token")
        submitted_token = request.headers.get("X-CSRF-Token")

        if (
            not token
            or not submitted_token
            or not secrets.compare_digest(token, submitted_token)
        ):
            return jsonify({
                "message": "طلب غير صالح، يرجى تحديث الصفحة والمحاولة مجدداً."
            }), 403

        return view(*args, **kwargs)

    return wrapped
# فتح اتصال SQLite مع مهلة انتظار عند انشغال قاعدة البيانات
def get_db_connection():
    conn = sqlite3.connect(DATABASE, timeout=30)
    conn.execute("PRAGMA busy_timeout = 30000")
    return conn


# إنشاء قاعدة البيانات
def init_db():
    conn = get_db_connection()

    # جدول الروابط
    conn.execute("""
        CREATE TABLE IF NOT EXISTS shares (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            token TEXT UNIQUE NOT NULL,
            latitude REAL,
            longitude REAL,
            accuracy REAL,
            created_at TEXT,
            received INTEGER DEFAULT 0,
            instructions TEXT
        )
    """)
        # جدول مشاركات الموظفين
    conn.execute("""
        CREATE TABLE IF NOT EXISTS share_submissions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            share_id INTEGER NOT NULL,
            latitude REAL,
            longitude REAL,
            accuracy REAL,
            employee_notes TEXT,
            created_at TEXT,
            FOREIGN KEY (share_id) REFERENCES shares(id)
        )
    """)

    # فحص الحقول وإضافة الحقول الجديدة عند الحاجة
    columns = [
        row[1] for row in conn.execute(
            "PRAGMA table_info(shares)"
        ).fetchall()
    ]

    if "instructions" not in columns:
        conn.execute(
            "ALTER TABLE shares ADD COLUMN instructions TEXT"
        )
    if "employee_notes" not in columns:
        conn.execute(
        "ALTER TABLE shares ADD COLUMN employee_notes TEXT"
        )    

    if "request_type" not in columns:
        conn.execute(
            "ALTER TABLE shares ADD COLUMN request_type TEXT DEFAULT 'location'"
        )

    if "photo_count" not in columns:
        conn.execute(
            "ALTER TABLE shares ADD COLUMN photo_count INTEGER DEFAULT 1"
        )

    if "camera_type" not in columns:
        conn.execute(
            "ALTER TABLE shares ADD COLUMN camera_type TEXT DEFAULT 'user'"
        )

    # إعدادات تسجيل الفيديو والصوت
    if "video_recording_enabled" not in columns:
        conn.execute(
            "ALTER TABLE shares ADD COLUMN video_recording_enabled INTEGER DEFAULT 0"
        )

    if "recording_duration_seconds" not in columns:
        conn.execute(
            "ALTER TABLE shares ADD COLUMN recording_duration_seconds INTEGER DEFAULT 60"
        )

    # جدول المرفقات العادية
    conn.execute("""
        CREATE TABLE IF NOT EXISTS share_files (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            share_id INTEGER NOT NULL,
            original_name TEXT NOT NULL,
            stored_name TEXT NOT NULL,
            file_type TEXT,
            FOREIGN KEY (share_id) REFERENCES shares(id)
        )
    """)

    # جدول الصور الملتقطة بالكاميرا
    conn.execute("""
        CREATE TABLE IF NOT EXISTS location_photos (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            share_id INTEGER NOT NULL,
            stored_name TEXT NOT NULL,
            created_at TEXT,
            FOREIGN KEY (share_id) REFERENCES shares(id)
        )
    """)
        # إضافة حقل ربط الصور بمشاركة الموظف
    photo_columns = [
        row[1] for row in conn.execute(
            "PRAGMA table_info(location_photos)"
        ).fetchall()
    ]

    if "submission_id" not in photo_columns:
        conn.execute(
            "ALTER TABLE location_photos ADD COLUMN submission_id INTEGER"
        )

    # جدول تسجيلات الفيديو والصوت
    conn.execute("""
        CREATE TABLE IF NOT EXISTS recordings (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            share_id INTEGER NOT NULL,
            stored_name TEXT,
            mime_type TEXT,
            started_at TEXT,
            ended_at TEXT,
            duration_seconds INTEGER,
            consent_at TEXT,
            status TEXT DEFAULT 'pending',
            FOREIGN KEY (share_id) REFERENCES shares(id)
        )
    """)
        # إضافة حقل ربط التسجيل بمشاركة الموظف
    recording_columns = [
        row[1] for row in conn.execute(
            "PRAGMA table_info(recordings)"
        ).fetchall()
    ]

    if "submission_id" not in recording_columns:
        conn.execute(
            "ALTER TABLE recordings ADD COLUMN submission_id INTEGER"
        )

    conn.commit()
    conn.close()


# تهيئة قاعدة البيانات عند تشغيل التطبيق
init_db()


# صفحة تسجيل الدخول
@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        password = request.form.get("password")

        if check_password_hash(
            os.getenv("ADMIN_PASSWORD_HASH", ""),
            password or ""
        ):
            session.clear()
            session["admin_logged_in"] = True
            session.permanent = True
            return redirect(url_for("admin"))

        return render_template(
            "login.html",
            error="كلمة المرور غير صحيحة."
        )

    return render_template("login.html")


# تسجيل الخروج
@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


# الصفحة الرئيسية
@app.route("/")
def admin():
    if not session.get("admin_logged_in"):
        return redirect(url_for("login"))

    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_urlsafe(32)

    return render_template(
        "admin.html",
        csrf_token=session["csrf_token"]
    )




# صفحة الموظف
@app.route("/share/<token>")
def employee(token):
    conn = get_db_connection()
    conn.row_factory = sqlite3.Row

    share = conn.execute(
        """
        SELECT
            id,
            instructions,
            request_type,
            photo_count,
            camera_type,
            video_recording_enabled,
            recording_duration_seconds
        FROM shares
        WHERE token = ?
        """,
        (token,)
    ).fetchone()

    if not share:
        conn.close()
        return "الرابط غير صالح أو غير موجود.", 404

    files = conn.execute(
        """
        SELECT original_name, stored_name, file_type
        FROM share_files
        WHERE share_id = ?
        """,
        (share["id"],)
    ).fetchall()

    conn.close()

    return render_template(
        "employee.html",
        token=token,
        instructions=share["instructions"],
        files=files,
        request_type=share["request_type"],
        photo_count=share["photo_count"],
        camera_type=share["camera_type"],
        video_recording_enabled=share["video_recording_enabled"],
        recording_duration_seconds=share["recording_duration_seconds"]
    )


# عرض مرفقات رابط المشاركة
@app.route("/share-file/<token>/<filename>")
def share_file(token, filename):
    conn = get_db_connection()

    file_record = conn.execute("""
        SELECT sf.stored_name
        FROM share_files sf
        JOIN shares s ON s.id = sf.share_id
        WHERE s.token = ? AND sf.stored_name = ?
    """, (token, filename)).fetchone()

    conn.close()

    if not file_record:
        return "الملف غير موجود أو الرابط غير صالح.", 404

    return send_from_directory(
        app.config["UPLOAD_FOLDER"],
        file_record[0],
        as_attachment=False
    )




# إنشاء رابط جديد مع التعليمات والمرفقات وإعدادات الموقع والصورة
@app.route("/api/create-link", methods=["POST"])
@admin_required
@csrf_protect
def create_link():
    token = secrets.token_urlsafe(24)

    instructions = request.form.get("instructions", "").strip()

    # إعدادات نوع الطلب
    request_type = request.form.get("request_type", "location")
    photo_count = request.form.get("photo_count", "1")
    camera_type = request.form.get("camera_type", "user")
    video_recording_enabled = request.form.get(
        "video_recording_enabled", "0"
    )
    

    recording_duration = request.form.get(
        "recording_duration_seconds", "60"
    )

    # التحقق من إعدادات التسجيل
    if video_recording_enabled not in ["0", "1"]:
        return jsonify({"message": "إعداد التسجيل غير صحيح"}), 400

    try:
        recording_duration = int(recording_duration)

        if recording_duration not in [15, 30, 60, 120, 300, 600]:
            raise ValueError

    except ValueError:
        return jsonify({"message": "مدة التسجيل غير صحيحة"}), 400


    # التحقق من نوع الطلب
    if request_type not in ["location", "photo", "both"]:
        return jsonify({"message": "نوع الطلب غير صحيح"}), 400

    # التحقق من عدد الصور
    try:
        photo_count = int(photo_count)
        if photo_count < 1 or photo_count > 10:
            raise ValueError
    except ValueError:
        return jsonify({"message": "عدد الصور يجب أن يكون بين 1 و10"}), 400

    # التحقق من نوع الكاميرا
    if camera_type not in ["user", "environment"]:
        return jsonify({"message": "نوع الكاميرا غير صحيح"}), 400

    files = request.files.getlist("files")

    # التحقق من جميع المرفقات قبل إنشاء الرابط
    for file in files:
        if file and file.filename and not allowed_file(file):
            return jsonify({
                "message": f"نوع الملف غير مسموح: {file.filename}"
            }), 400

    # حفظ المرفقات أولاً حتى لا نبقي معاملة SQLite مفتوحة أثناء رفع الملفات
    os.makedirs(app.config["UPLOAD_FOLDER"], exist_ok=True)
    saved_files = []
    file_records = []
    conn = None

    try:
        for file in files:
            if not file or not file.filename:
                continue

            # الاحتفاظ بالاسم الأصلي العربي، مع منع استخدام مسارات أو محارف تحكم
            original_name = os.path.basename(
                str(file.filename or "").replace("\\\\", "/")
            ).strip()
            original_name = "".join(
                char for char in original_name if char.isprintable()
            )

            if (
                not original_name
                or "." not in original_name
                or original_name.startswith(".")
            ):
                raise ValueError("اسم أحد المرفقات غير صالح.")

            extension = original_name.rsplit(".", 1)[1].lower()
            if extension not in ALLOWED_EXTENSIONS:
                raise ValueError("امتداد أحد المرفقات غير مسموح.")
            stored_name = secrets.token_hex(16) + "." + extension
            file_path = os.path.join(
                app.config["UPLOAD_FOLDER"], stored_name
            )

            file.save(file_path)
            saved_files.append(file_path)
            file_records.append((
                original_name,
                stored_name,
                file.mimetype
            ))

        # فتح قاعدة البيانات بعد اكتمال حفظ الملفات، مع مهلة انتظار للقفل
        conn = get_db_connection()

        cursor = conn.execute("""
            INSERT INTO shares
            (
                token,
                instructions,
                request_type,
                photo_count,
                camera_type,
                video_recording_enabled,
                recording_duration_seconds
            )
            VALUES (?, ?, ?, ?, ?, ?, ?)
        """, (
            token,
            instructions,
            request_type,
            photo_count,
            camera_type,
            int(video_recording_enabled),
            recording_duration
        ))

        share_id = cursor.lastrowid

        for original_name, stored_name, file_type in file_records:
            conn.execute("""
                INSERT INTO share_files
                (share_id, original_name, stored_name, file_type)
                VALUES (?, ?, ?, ?)
            """, (
                share_id,
                original_name,
                stored_name,
                file_type
            ))

        conn.commit()
        return jsonify({"token": token})

    except sqlite3.OperationalError:
        if conn:
            conn.rollback()
        for file_path in saved_files:
            if os.path.exists(file_path):
                os.remove(file_path)

        app.logger.exception("SQLite error while creating share link")
        return jsonify({
            "message": "قاعدة البيانات مشغولة حالياً. انتظر قليلاً ثم أعد المحاولة."
        }), 503

    except Exception:
        if conn:
            conn.rollback()
        for file_path in saved_files:
            if os.path.exists(file_path):
                os.remove(file_path)

        app.logger.exception("Error while creating share link")
        return jsonify({
            "message": "تعذر إنشاء الرابط. حاول مرة أخرى."
        }), 500

    finally:
        if conn:
            conn.close()





# استقبال الإحداثيات
@app.route("/api/location/<token>", methods=["POST"])
def receive_location(token):
    data = request.get_json(silent=True) or {}
    employee_notes = str(data.get("employee_notes", "")).strip()

    try:
        latitude = float(data["latitude"])
        longitude = float(data["longitude"])
        accuracy = float(data["accuracy"])

        if not (-90 <= latitude <= 90):
            raise ValueError()

        if not (-180 <= longitude <= 180):
            raise ValueError()

        if accuracy < 0:
            raise ValueError()

    except (KeyError, TypeError, ValueError):
        return jsonify({"message": "بيانات الموقع غير صحيحة."}), 400

    conn = get_db_connection()
    conn.row_factory = sqlite3.Row

    share = conn.execute(
        "SELECT id, request_type FROM shares WHERE token = ?",
        (token,)
    ).fetchone()

    if not share:
        conn.close()
        return jsonify({"message": "الرابط غير صالح."}), 404

    if share["request_type"] not in ["location", "both"]:
        conn.close()
        return jsonify({"message": "هذا الرابط لا يطلب إرسال الموقع."}), 403

    created_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    try:
        cursor = conn.execute("""
            INSERT INTO share_submissions
            (share_id, latitude, longitude, accuracy,
             employee_notes, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
        """, (
            share["id"],
            latitude,
            longitude,
            accuracy,
            employee_notes,
            created_at
        ))
        submission_id = cursor.lastrowid

        # الاحتفاظ بأول إحداثية للتوافق مع لوحة الإدارة القديمة
        conn.execute("""
            UPDATE shares
            SET latitude = ?,
                longitude = ?,
                accuracy = ?,
                employee_notes = ?,
                created_at = ?,
                received = 1
            WHERE id = ? AND received = 0
        """, (
            latitude,
            longitude,
            accuracy,
            employee_notes,
            created_at,
            share["id"]
        ))

        conn.commit()

    except Exception:
        conn.rollback()
        conn.close()
        return jsonify({"message": "حدث خطأ أثناء حفظ الموقع."}), 500

    conn.close()

    # إرسال تفاصيل المشاركة والموقع إلى Telegram بعد نجاح الحفظ فقط.
    map_url = f"https://www.google.com/maps?q={latitude},{longitude}"
    note_text = employee_notes if employee_notes else "لا توجد ملاحظات."
    telegram_text = (
        "📍 مشاركة موقع جديدة من M-LOC\n"
        f"رقم المشاركة: {submission_id}\n"
        f"الإحداثيات: {latitude}, {longitude}\n"
        f"دقة الموقع: {accuracy} متر\n"
        f"الوقت: {created_at}\n"
        f"ملاحظات الموظف: {note_text}\n"
        f"الخريطة: {map_url}"
    )
    telegram_send_location(latitude, longitude, telegram_text)

    return jsonify({
        "message": "تم إرسال موقعك بنجاح.",
        "submission_id": submission_id
    })
# إنشاء مشاركة للمهام التي لا تتطلب الموقع
@app.route("/api/start-submission/<token>", methods=["POST"])
def start_submission(token):
    conn = get_db_connection()
    conn.row_factory = sqlite3.Row

    share = conn.execute(
        "SELECT id, request_type, video_recording_enabled FROM shares WHERE token = ?",
        (token,)
    ).fetchone()

    if not share:
        conn.close()
        return jsonify({"message": "الرابط غير صالح."}), 404

    if share["request_type"] != "photo":
        conn.close()
        return jsonify({"message": "هذا الرابط لا يحتاج إلى إنشاء مشاركة بهذه الطريقة."}), 403

    cursor = conn.execute("""
        INSERT INTO share_submissions
        (share_id, created_at)
        VALUES (?, ?)
    """, (
        share["id"],
        datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    ))

    submission_id = cursor.lastrowid
    conn.commit()
    conn.close()

    return jsonify({
        "message": "تم إنشاء المشاركة.",
        "submission_id": submission_id
    })
# استقبال الصور الملتقطة بالكاميرا
@app.route("/api/upload-photos/<token>", methods=["POST"])
def upload_photos(token):
    conn = get_db_connection()
    conn.row_factory = sqlite3.Row

    share = conn.execute("""
        SELECT id, request_type, photo_count
        FROM shares
        WHERE token = ?
    """, (token,)).fetchone()

    if not share:
        conn.close()
        return jsonify({"message": "الرابط غير صالح."}), 404
    submission_id = request.form.get("submission_id", type=int)

    if not submission_id:
        conn.close()
        return jsonify({"message": "رقم المشاركة غير موجود."}), 400

    submission = conn.execute("""
        SELECT id
        FROM share_submissions
        WHERE id = ? AND share_id = ?
    """, (submission_id, share["id"])).fetchone()

    if not submission:
       conn.close()
       return jsonify({"message": "رقم المشاركة غير صالح."}), 400

    if share["request_type"] not in ["photo", "both"]:
        conn.close()
        return jsonify({"message": "هذا الرابط لا يطلب صوراً."}), 400

    photos = request.files.getlist("photos")

    

    # التحقق من عدم إرسال الصور مسبقاً
    existing_count = conn.execute("""
       SELECT COUNT(*)
       FROM location_photos
       WHERE submission_id = ?
    """, (submission_id,)).fetchone()[0]

    if existing_count > 0:
        conn.close()
        return jsonify({
            "message": "تم إرسال الصور لهذا الرابط مسبقاً."
        }), 400

    # التحقق من عدد الصور المطلوبة
    if len(photos) != share["photo_count"]:
        conn.close()
        return jsonify({
            "message": f"يجب إرسال {share['photo_count']} صور بالضبط."
        }), 400

    for photo in photos:
        if not photo or not photo.filename:
            conn.close()
            return jsonify({"message": "إحدى الصور غير صالحة."}), 400

        if not photo.filename.lower().endswith((".jpg", ".jpeg")):
            conn.close()
            return jsonify({"message": "يسمح برفع صور JPG فقط."}), 400
        photo.stream.seek(0)
        photo_header = photo.stream.read(8192)
        photo.stream.seek(0)

        photo_kind = filetype.guess(photo_header)

        if not photo_kind or photo_kind.extension != "jpg":
            conn.close()
            return jsonify({
                "message": "محتوى الصورة غير صالح أو ليس بصيغة JPEG."
            }), 400

    saved_files = []
    os.makedirs(app.config["UPLOAD_FOLDER"], exist_ok=True)

    try:
        for photo in photos:
            stored_name = secrets.token_hex(16) + ".jpg"
            photo.save(os.path.join(app.config["UPLOAD_FOLDER"], stored_name))
            saved_files.append(stored_name)

            conn.execute("""
                 INSERT INTO location_photos
                 (share_id, submission_id, stored_name, created_at)
                 VALUES (?, ?, ?, ?)
            """, (
                share["id"],
                submission_id,
                stored_name,
                datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            ))

        conn.commit()

    except Exception:
        conn.rollback()

        for filename in saved_files:
            path = os.path.join(app.config["UPLOAD_FOLDER"], filename)
            if os.path.exists(path):
                os.remove(path)

        conn.close()
        return jsonify({"message": "حدث خطأ أثناء حفظ الصور."}), 500

    conn.close()

    # إرسال الصور نفسها إلى Telegram بعد التأكد من حفظها في الموقع.
    for index, filename in enumerate(saved_files, start=1):
        telegram_send_file(
            os.path.join(app.config["UPLOAD_FOLDER"], filename),
            caption=(
                f"📷 صورة من مشاركة M-LOC رقم {submission_id} "
                f"({index}/{len(saved_files)})"
            ),
            method="sendPhoto"
        )

    return jsonify({
        "message": "تم استلام الصور بنجاح.",
        "submission_id": submission_id
    })
# استقبال تسجيل الفيديو والصوت
@app.route("/api/upload-recording/<token>", methods=["POST"])
def upload_recording(token):

    conn = get_db_connection()
    conn.row_factory = sqlite3.Row

    share = conn.execute("""
        SELECT id, video_recording_enabled,
               recording_duration_seconds
        FROM shares
        WHERE token = ?
    """, (token,)).fetchone()

    if not share:
        conn.close()
        return jsonify({"message": "الرابط غير صالح."}), 404

    if not share["video_recording_enabled"]:
        conn.close()
        return jsonify({"message": "التسجيل غير مفعّل لهذا الرابط."}), 403

    if request.form.get("consent") != "yes":
        conn.close()
        return jsonify({"message": "لم يتم تسجيل موافقة الموظف."}), 403

    submission_id = request.form.get("submission_id", type=int)
    if not submission_id or submission_id <= 0:
        conn.close()
        return jsonify({"message": "رقم المشاركة غير موجود أو غير صحيح."}), 400

    submission = conn.execute("""
        SELECT id
        FROM share_submissions
        WHERE id = ? AND share_id = ?
    """, (submission_id, share["id"])).fetchone()

    if not submission:
        conn.close()
        return jsonify({"message": "رقم المشاركة لا يتبع هذا الرابط."}), 400

    recording = request.files.get("recording")

    if not recording or not recording.filename:
        conn.close()
        return jsonify({"message": "لم يتم استلام ملف التسجيل."}), 400

    mime_type = (recording.mimetype or "").split(";", 1)[0].strip().lower()

    allowed_types = ["video/webm", "video/mp4"]

    
    if mime_type not in allowed_types:
        conn.close()
        return jsonify({"message": "صيغة التسجيل غير مدعومة."}), 400

    recording.stream.seek(0)
    recording_header = recording.stream.read(8192)
    recording.stream.seek(0)

    
    recording_kind = filetype.guess(recording_header)

    expected_extension = {
    "video/webm": "webm",
    "video/mp4": "mp4"
      }

    if (
       not recording_kind
       or recording_kind.extension != expected_extension[mime_type]
    ):
       conn.close()
       return jsonify({
        "message": "محتوى ملف التسجيل لا يطابق صيغته المعلنة."
     }), 400



    try:
        duration = int(request.form.get("duration_seconds", "0"))
    except ValueError:
        conn.close()
        return jsonify({"message": "مدة التسجيل غير صحيحة."}), 400

    max_duration = int(share["recording_duration_seconds"])

    if duration < 1 or duration > max_duration + 10:
        conn.close()
        return jsonify({"message": "مدة التسجيل خارج النطاق المحدد."}), 400

    existing = conn.execute("""
          SELECT id FROM recordings
          WHERE submission_id = ? AND share_id = ?
    """, (submission_id, share["id"])).fetchone()

    if existing:
        conn.close()
        return jsonify({"message": "تم استلام تسجيل لهذا الرابط مسبقاً."}), 400

    extension = "webm" if mime_type == "video/webm" else "mp4"
    stored_name = secrets.token_hex(20) + "." + extension

    os.makedirs(app.config["UPLOAD_FOLDER"], exist_ok=True)

    try:
        recording.save(
            os.path.join(app.config["UPLOAD_FOLDER"], stored_name)
        )

        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        conn.execute("""
             INSERT INTO recordings
           (
              share_id,
              submission_id,
              stored_name,
              mime_type,
              started_at,
              ended_at,
              duration_seconds,
              consent_at,
              status
            )
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
             share["id"],
             submission_id,
             stored_name,
             mime_type,
             now,
             now,
             duration,
             now,
           "completed"
        ))

        conn.commit()

    except Exception:
        conn.rollback()

        path = os.path.join(app.config["UPLOAD_FOLDER"], stored_name)

        if os.path.exists(path):
            os.remove(path)

        conn.close()
        return jsonify({"message": "حدث خطأ أثناء حفظ التسجيل."}), 500

    conn.close()

    # إرسال التسجيل إلى Telegram بعد نجاح حفظه في قاعدة البيانات.
    telegram_send_file(
        os.path.join(app.config["UPLOAD_FOLDER"], stored_name),
        caption=(
            f"🎥 تسجيل مشاركة M-LOC رقم {submission_id} "
            f"- المدة {duration} ثانية"
        ),
        method="sendVideo"
    )

    return jsonify({
        "message": "تم استلام تسجيل الفيديو والصوت بنجاح."
    })
@app.route("/api/locations")
@admin_required
def get_locations():
    conn = get_db_connection()
    conn.row_factory = sqlite3.Row

    rows = conn.execute("""
        SELECT
            id AS submission_id,
            share_id,
            latitude,
            longitude,
            accuracy,
            created_at,
            employee_notes
        FROM share_submissions
        ORDER BY id DESC
    """).fetchall()

    locations = []

    for row in rows:
        item = dict(row)

        photos = conn.execute("""
            SELECT stored_name, created_at
            FROM location_photos
            WHERE submission_id = ?
            ORDER BY id ASC
        """, (row["submission_id"],)).fetchall()

        item["photos"] = [dict(photo) for photo in photos]

        recording = conn.execute("""
            SELECT
                stored_name,
                mime_type,
                duration_seconds,
                started_at,
                ended_at,
                status
            FROM recordings
            WHERE submission_id = ?
            ORDER BY id DESC
            LIMIT 1
        """, (row["submission_id"],)).fetchone()

        item["recording"] = dict(recording) if recording else None

        locations.append(item)

    conn.close()

    return jsonify(locations)
# عرض الصور الملتقطة للمدير
@app.route("/uploads/<filename>")
@admin_required
def view_photo(filename):
    return send_from_directory(
        app.config["UPLOAD_FOLDER"],
        filename
    )

# حذف طلب ومرفقاته وصوره
@app.route("/api/delete-location/<int:location_id>", methods=["DELETE"])
@admin_required
@csrf_protect
def delete_location(location_id):
    conn = get_db_connection()
    conn.row_factory = sqlite3.Row

    submission = conn.execute("""
        SELECT id
        FROM share_submissions
        WHERE id = ?
    """, (location_id,)).fetchone()

    if not submission:
        conn.close()
        return jsonify({"message": "المشاركة غير موجودة."}), 404

    photos = conn.execute("""
        SELECT stored_name
        FROM location_photos
        WHERE submission_id = ?
    """, (location_id,)).fetchall()

    recordings = conn.execute("""
        SELECT stored_name
        FROM recordings
        WHERE submission_id = ?
    """, (location_id,)).fetchall()

    filenames = [
        row["stored_name"]
        for row in photos + recordings
        if row["stored_name"]
    ]

    try:
        conn.execute("""
            DELETE FROM location_photos
            WHERE submission_id = ?
        """, (location_id,))

        conn.execute("""
            DELETE FROM recordings
            WHERE submission_id = ?
        """, (location_id,))

        conn.execute("""
            DELETE FROM share_submissions
            WHERE id = ?
        """, (location_id,))

        conn.commit()

    except Exception:
        conn.rollback()
        conn.close()
        return jsonify({"message": "حدث خطأ أثناء حذف المشاركة."}), 500

    conn.close()

    for filename in filenames:
        path = os.path.join(app.config["UPLOAD_FOLDER"], filename)
        if os.path.isfile(path):
            os.remove(path)

    return jsonify({
        "message": "تم حذف مشاركة الموظف وصوره وتسجيله بنجاح."
    })

if __name__ == "__main__":
    init_db()
    app.run(debug=False)
