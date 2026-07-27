import os
import io
import csv
import hashlib
import mimetypes
import qrcode
from datetime import datetime
from flask import Flask, render_template, request, redirect, url_for, flash, send_file
from flask_login import LoginManager, login_user, logout_user, login_required, current_user
from flask_bcrypt import Bcrypt
from werkzeug.utils import secure_filename
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from minio import Minio
from minio.error import S3Error
from models import db, User, Document, AuditLog
from minio_client import *

app = Flask(__name__)
app.config['SECRET_KEY'] = 'super-secret-key-for-legal-docs'
app.config['SQLALCHEMY_DATABASE_URI'] = os.getenv('DATABASE_URL', 'sqlite:///legal_docs.db')
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
app.config['UPLOAD_FOLDER'] = 'uploads'

# Initialize extensions
db.init_app(app)
bcrypt = Bcrypt(app)
login_manager = LoginManager(app)
login_manager.login_view = 'login'

# MinIO Client Setup
minio_client = Minio(
    "minio:9000" if os.getenv('DATABASE_URL') else "localhost:9000",
    access_key="minioadmin",
    secret_key="minioadmin",
    secure=False
)

# Create MinIO bucket if it doesn't exist
try:
    if not minio_client.bucket_exists("documents"):
        minio_client.make_bucket("documents")
except Exception as e:
    print(f"MinIO connection error (will retry later): {e}")

@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))

# --- Helper Functions ---
def generate_hash(file_content):
    return hashlib.sha256(file_content).hexdigest()

def sign_document_hash(hash_value, private_key_path='keys/private_key.pem'):
    with open(private_key_path, 'rb') as key_file:
        private_key = serialization.load_pem_private_key(key_file.read(), password=None)
    signature = private_key.sign(hash_value.encode(), padding.PKCS1v15(), hashes.SHA256())
    return signature

def verify_document_hash(hash_value, signature, public_key_path='keys/public_key.pem'):
    with open(public_key_path, 'rb') as key_file:
        public_key = serialization.load_pem_public_key(key_file.read())
    try:
        public_key.verify(signature, hash_value.encode(), padding.PKCS1v15(), hashes.SHA256())
        return True
    except Exception:
        return False

def log_audit(document_id, action, details=None):
    audit = AuditLog(
        document_id=document_id,
        user_id=current_user.id if current_user.is_authenticated else None,
        action=action,
        ip_address=request.remote_addr,
        details=details
    )
    db.session.add(audit)
    db.session.commit()

@app.route('/activity')
@login_required
def activity():

    if current_user.role != "admin":
        flash("Access denied.", "danger")
        return redirect(url_for("dashboard"))

    logs = AuditLog.query.order_by(
        AuditLog.timestamp.desc()
    ).limit(100).all()

    return render_template(
        "activity.html",
        logs=logs
    )

@app.route('/export_activity')
@login_required
def export_activity():

    # Admin only
    if current_user.role != "admin":
        flash("Access denied.", "danger")
        return redirect(url_for("dashboard"))

    logs = AuditLog.query.order_by(
        AuditLog.timestamp.desc()
    ).all()

    output = io.StringIO()
    writer = csv.writer(output)

    writer.writerow([
        "Timestamp",
        "User ID",
        "Document ID",
        "Action",
        "IP Address",
        "Details"
    ])

    for log in logs:
        writer.writerow([
            log.timestamp,
            log.user_id,
            log.document_id,
            log.action,
            log.ip_address,
            log.details
        ])

    response = app.response_class(
        output.getvalue(),
        mimetype="text/csv"
    )

    response.headers[
        "Content-Disposition"
    ] = "attachment; filename=audit_logs.csv"

    return response

# --- Routes ---
@app.route('/')
def index():
    if current_user.is_authenticated:
        return redirect(url_for('dashboard'))
    return render_template('index.html')

@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form['username']
        email = request.form['email']
        password = request.form['password']
        role = request.form['role']
        
        if User.query.filter_by(username=username).first():
            flash('Username already exists', 'danger')
            return redirect(url_for('register'))
        
        hashed_password = bcrypt.generate_password_hash(password).decode('utf-8')
        user = User(username=username, email=email, password=hashed_password, role=role)
        db.session.add(user)
        db.session.commit()
        
        flash('Registration successful! Please login.', 'success')
        return redirect(url_for('login'))
    return render_template('register.html')

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        user = User.query.filter_by(username=username).first()
        
        if user and bcrypt.check_password_hash(user.password, password):
            login_user(user)
            return redirect(url_for('dashboard'))
        else:
            flash('Login failed. Check username and password', 'danger')
    return render_template('login.html')

@app.route('/logout')
@login_required
def logout():
    logout_user()
    return redirect(url_for('index'))

@app.route('/profile')
@login_required
def profile():

    uploaded = Document.query.filter_by(
        uploaded_by=current_user.id
    ).count()

    signed = Document.query.filter_by(
        uploaded_by=current_user.id,
        status="signed"
    ).count()

    verified = Document.query.filter_by(
        uploaded_by=current_user.id,
        status="verified"
    ).count()

    documents = Document.query.filter_by(
        uploaded_by=current_user.id
    ).order_by(Document.uploaded_at.desc()).all()

    return render_template(
        "profile.html",
        uploaded=uploaded,
        signed=signed,
        verified=verified,
        documents=documents
    )

@app.route('/dashboard')
@login_required
def dashboard():

    # Search keyword
    search = request.args.get("search", "").strip()

    # Admin sees all documents
    if current_user.role == 'admin':
        query = Document.query
    else:
        query = Document.query.filter_by(uploaded_by=current_user.id)

    # Apply search filter
    if search:
        query = query.filter(Document.original_name.ilike(f"%{search}%"))

    documents = query.all()

    # Dashboard statistics
    total_documents = len(documents)
    signed_documents = len([d for d in documents if d.status == "signed"])
    verified_documents = len([d for d in documents if d.status == "verified"])
    pending_documents = len([d for d in documents if d.status == "pending"])
    tampered_documents = len([d for d in documents if d.status == "tampered"])

    # Admin only
    total_users = User.query.count()

    # Latest five documents
    recent_documents = sorted(
        documents,
        key=lambda x: x.uploaded_at,
        reverse=True
    )[:5]

    return render_template(
        "dashboard.html",
        documents=documents,
        recent_documents=recent_documents,
        total_documents=total_documents,
        signed_documents=signed_documents,
        verified_documents=verified_documents,
        pending_documents=pending_documents,
        tampered_documents=tampered_documents,
        total_users=total_users,
        search=search
    )

@app.route('/upload', methods=['GET', 'POST'])
@login_required
def upload_document():
    if request.method == 'POST':
        if 'document' not in request.files:
            flash('No file selected', 'danger')
            return redirect(request.url)
        
        file = request.files['document']
        if file.filename == '':
            flash('No file selected', 'danger')
            return redirect(request.url)
        
        filename = secure_filename(file.filename)
        file_content = file.read()
        file_hash = generate_hash(file_content)
        
        # Save to MinIO
        object_name = f"{current_user.id}/{datetime.now().timestamp()}_{filename}"
        try:
            minio_client.put_object("documents", object_name, io.BytesIO(file_content), len(file_content))
        except S3Error as err:
            flash(f'Upload to storage failed: {err}', 'danger')
            return redirect(request.url)
        
        # Save to Database
        doc = Document(
            filename=object_name,
            original_name=filename,
            sha256_hash=file_hash,
            uploaded_by=current_user.id,
            status='uploaded'
        )
        db.session.add(doc)
        db.session.commit()
        
        log_audit(doc.id, 'upload', f'Uploaded {filename}')
        flash('Document uploaded successfully!', 'success')
        return redirect(url_for('sign_document', doc_id=doc.id))
    
    return render_template('upload.html')

@app.route('/sign/<int:doc_id>', methods=['GET', 'POST'])
@login_required
def sign_document(doc_id):
    document = Document.query.get_or_404(doc_id)
    
    if request.method == 'POST':
        # Sign the hash
        signature = sign_document_hash(document.sha256_hash)
        
        # Save signature to MinIO
        sig_object_name = f"{document.filename}.sig"
        try:
            minio_client.put_object("documents", sig_object_name, io.BytesIO(signature), len(signature))
            document.signature_file = sig_object_name
            document.status = 'signed'
            document.signed_at = datetime.utcnow()
            db.session.commit()
            
            log_audit(document.id, 'sign', 'Document signed with RSA Private Key')
            
            # Generate QR code
            qr = qrcode.QRCode(version=1, box_size=10, border=5)
            qr.add_data(f"Document ID: {document.id} | Hash: {document.sha256_hash}")
            qr.make(fit=True)
            img = qr.make_image(fill_color="black", back_color="white")
            
            img_bytes = io.BytesIO()
            img.save(img_bytes, format='PNG')
            img_bytes.seek(0)
            import base64
            qr_b64 = base64.b64encode(img_bytes.getvalue()).decode('utf-8')
            
            flash('Document signed successfully!', 'success')
            return render_template('sign_success.html', document=document, signature=signature.hex(), qr_code=qr_b64)
        
        except S3Error as err:
            flash(f'Signing failed: {err}', 'danger')
            return redirect(request.url)
            
    return render_template('sign.html', document=document)

@app.route('/verify/<int:doc_id>', methods=['GET', 'POST'])
@login_required
def verify_document(doc_id):

    document = Document.query.get_or_404(doc_id)

    if request.method == 'POST':

        if 'document' not in request.files:
            flash('Please upload a document.', 'danger')
            return redirect(request.url)

        uploaded_file = request.files['document']

        uploaded_content = uploaded_file.read()
        uploaded_hash = generate_hash(uploaded_content)

        # Retrieve signature from MinIO
        try:
            response = minio_client.get_object(
                "documents",
                document.signature_file
            )

            signature_content = response.read()
            response.close()
            response.release_conn()

        except S3Error as err:
            flash(f'Unable to retrieve signature: {err}', 'danger')
            return redirect(request.url)

        # Verify signature
        is_valid = verify_document_hash(
            uploaded_hash,
            signature_content
        )

        if is_valid and uploaded_hash == document.sha256_hash:

            document.status = 'verified'
            document.verified_at = datetime.utcnow()

            db.session.commit()

            log_audit(
                document.id,
                'verify',
                'Signature verified - VALID'
            )

            flash(
                'Signature is VALID! Document has not been tampered.',
                'success'
            )

            return render_template(
                'verify_result.html',
                document=document,
                valid=True
            )

        else:

            document.status = 'tampered'

            db.session.commit()

            log_audit(
                document.id,
                'verify',
                'Signature verification - INVALID/TAMPERED'
            )

            flash(
                'Signature is INVALID! Document may have been tampered.',
                'danger'
            )

            return render_template(
                'verify_result.html',
                document=document,
                valid=False
            )

    return render_template(
        'verify.html',
        document=document
    )

@app.route('/audit/<int:doc_id>')
@login_required
def audit_log(doc_id):
    document = Document.query.get_or_404(doc_id)
    logs = AuditLog.query.filter_by(
        document_id=doc_id
    ).order_by(AuditLog.timestamp.desc()).all()

    return render_template(
        'audit.html',
        document=document,
        logs=logs
    )

@app.route('/view/<int:doc_id>')
@login_required
def view_document(doc_id):

    document = Document.query.get_or_404(doc_id)

    try:
        response = minio_client.get_object(
            "documents",
            document.filename
        )

        file_data = response.read()

        response.close()
        response.release_conn()

        from flask import Response

        # Detect file MIME type automatically
        mime_type, _ = mimetypes.guess_type(document.original_name)

        if mime_type is None:
            mime_type = "application/octet-stream"

        return Response(
            file_data,
            mimetype=mime_type
        )

    except S3Error as err:

        flash(f"Unable to open file: {err}", "danger")

        return redirect(url_for("dashboard"))

@app.route('/download/<int:doc_id>')
@login_required
def download_document(doc_id):

    document = Document.query.get_or_404(doc_id)

    try:
        response = minio_client.get_object(
            "documents",
            document.filename
        )

        file_data = response.read()

        response.close()
        response.release_conn()

        from flask import Response

        return Response(
            file_data,
            mimetype="application/octet-stream",
            headers={
                "Content-Disposition":
                f"attachment; filename={document.original_name}"
            }
        )

    except S3Error as err:

        flash(f"Download failed: {err}", "danger")

        return redirect(url_for("dashboard"))

@app.route('/delete/<int:doc_id>')
@login_required
def delete_document(doc_id):

    document = Document.query.get_or_404(doc_id)

    # Only the uploader or an admin can delete
    if current_user.role != "admin" and document.uploaded_by != current_user.id:
        flash("You are not authorized to delete this document.", "danger")
        return redirect(url_for("dashboard"))

    try:
        # Delete document from MinIO
        minio_client.remove_object("documents", document.filename)

        # Delete signature if it exists
        if document.signature_file:
            try:
                minio_client.remove_object("documents", document.signature_file)
            except:
                pass

        # Delete audit logs
        AuditLog.query.filter_by(document_id=document.id).delete()

        # Delete database record
        db.session.delete(document)
        db.session.commit()

        flash("Document deleted successfully.", "success")

    except Exception as e:
        flash(f"Delete failed: {e}", "danger")

    return redirect(url_for("dashboard"))

# -----------------------------
# Secure HTTP Headers
# -----------------------------
@app.after_request
def apply_security_headers(response):
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Cache-Control"] = "no-store"
    return response
        
# ============================
# Initialize Database & MinIO
# ============================

with app.app_context():

    create_bucket()

    db.create_all()

    if not User.query.filter_by(username='admin').first():

        hashed_pw = bcrypt.generate_password_hash(
            'admin123'
        ).decode('utf-8')

        admin = User(
            username='admin',
            email='admin@legal.com',
            password=hashed_pw,
            role='admin'
        )

        db.session.add(admin)
        db.session.commit()

        print("====================================")
        print("Default Admin Account Created")
        print("Username : admin")
        print("Password : admin123")
        print("====================================")


# ============================
# Run Flask Application
# ============================

if __name__ == '__main__':
    app.run(
        host='0.0.0.0',
        port=5000,
        debug=True
    )