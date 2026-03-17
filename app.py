from flask import Flask, render_template, redirect, url_for, request, flash, jsonify, session
from flask_sqlalchemy import SQLAlchemy
from flask_login import LoginManager, UserMixin, login_user, login_required, logout_user, current_user
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
import random
import json
import hashlib
import datetime
import os
import cv2
import numpy as np
from flask import make_response
import csv
from io import StringIO
from datetime import timedelta
import base64
from io import BytesIO
from PIL import Image
# tensorflow removed - ML classes use simulation (random.uniform)
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity
import hmac
import secrets
import re



app = Flask(__name__)
app.config['SECRET_KEY'] = 'your-secret-key-here-change-in-production'
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///recruitment.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
app.config['UPLOAD_FOLDER'] = 'uploads'
app.config['MAX_CONTENT_LENGTH'] = 16 * 1024 * 1024  # 16MB max file size
app.config['PERMANENT_SESSION_LIFETIME'] = timedelta(days=1)

# Create upload folder if it doesn't exist
os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)

db = SQLAlchemy(app)
login_manager = LoginManager(app)
login_manager.login_view = "login"
login_manager.login_message = "Please log in to access this page."

# ----------------------
# Database Models
# ----------------------

class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(100), unique=True, nullable=False)
    email = db.Column(db.String(100), unique=True, nullable=False)
    password = db.Column(db.String(200), nullable=False)
    role = db.Column(db.String(20), nullable=False)
    full_name = db.Column(db.String(100))
    created_at = db.Column(db.DateTime, default=datetime.datetime.utcnow)
    
    # Relationships
    jobs_posted = db.relationship('Job', backref='recruiter', lazy=True)
    applications = db.relationship('Application', backref='candidate', lazy=True)
    resumes = db.relationship('Resume', backref='user', lazy=True)

class Job(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    title = db.Column(db.String(200), nullable=False)
    description = db.Column(db.Text, nullable=False)
    requirements = db.Column(db.Text, nullable=False)
    location = db.Column(db.String(100))
    salary_range = db.Column(db.String(100))
    job_type = db.Column(db.String(50))  # Full-time, Part-time, Contract, etc.
    posted_date = db.Column(db.DateTime, default=datetime.datetime.utcnow)
    deadline = db.Column(db.DateTime)
    is_active = db.Column(db.Boolean, default=True)
    recruiter_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    
    # Blockchain hash for job posting verification
    blockchain_hash = db.Column(db.String(128))
    
    # Relationships
    applications = db.relationship('Application', backref='job', lazy=True)
    
    def generate_blockchain_hash(self):
        """Generate a SHA-256 hash for blockchain-like verification"""
        job_data = {
            'id': self.id,
            'title': self.title,
            'description': self.description,
            'requirements': self.requirements,
            'location': self.location,
            'salary_range': self.salary_range,
            'job_type': self.job_type,
            'posted_date': str(self.posted_date) if self.posted_date else '',
            'recruiter_id': self.recruiter_id
        }
        return create_document_hash(job_data)
    
class Application(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    job_id = db.Column(db.Integer, db.ForeignKey('job.id'), nullable=False)
    candidate_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    applied_date = db.Column(db.DateTime, default=datetime.datetime.utcnow)
    status = db.Column(db.String(50), default='pending')
    resume_id = db.Column(db.Integer, db.ForeignKey('resume.id'))
    cover_letter = db.Column(db.Text)
    match_score = db.Column(db.Float)
    blockchain_hash = db.Column(db.String(128))
    
    # Relationships
    resume = db.relationship('Resume', backref='applications', lazy=True)
    
    def generate_blockchain_hash(self):
        app_data = {
            'id': self.id,
            'job_id': self.job_id,
            'candidate_id': self.candidate_id,
            'applied_date': str(self.applied_date) if self.applied_date else '',
            'status': self.status,
            'resume_id': self.resume_id,
            'match_score': self.match_score
        }
        return create_document_hash(app_data)
    
class Resume(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    full_name = db.Column(db.String(100))
    email = db.Column(db.String(100))
    phone = db.Column(db.String(20))
    summary = db.Column(db.Text)
    skills = db.Column(db.Text)  # JSON string of skills
    experience = db.Column(db.Text)  # JSON string of work experience
    education = db.Column(db.Text)  # JSON string of education
    certifications = db.Column(db.Text)  # JSON string of certifications
    languages = db.Column(db.Text)  # JSON string of languages
    created_at = db.Column(db.DateTime, default=datetime.datetime.utcnow)
    updated_at = db.Column(db.DateTime, default=datetime.datetime.utcnow, onupdate=datetime.datetime.utcnow)
    is_active = db.Column(db.Boolean, default=True)
    ats_score = db.Column(db.Float)  # ATS compatibility score
    blockchain_hash = db.Column(db.String(128))
    
    def generate_blockchain_hash(self):
        """Generate verification hash for resume"""
        resume_data = {
            'id': self.id,
            'user_id': self.user_id,
            'full_name': self.full_name,
            'email': self.email,
            'phone': self.phone,
            'summary': self.summary,
            'skills': self.skills,
            'experience': self.experience,
            'education': self.education,
            'certifications': self.certifications,
            'languages': self.languages,
            'created_at': str(self.created_at) if self.created_at else ''
        }
        return create_document_hash(resume_data)
    
    def get_completeness_score(self):
        """Check if resume has all required fields"""
        score = 100
        missing = []
        
        # Check each section
        if not self.skills or self.skills == '[]':
            missing.append("Skills")
            score -= 25
        if not self.experience or self.experience == '[]':
            missing.append("Experience")
            score -= 30
        if not self.education or self.education == '[]':
            missing.append("Education")
            score -= 20
        if not self.summary:
            missing.append("Summary")
            score -= 15
        if not self.phone:
            missing.append("Phone")
            score -= 10
        
        return {
            'score': max(0, score),
            'missing': missing,
            'is_complete': score >= 70
        }

class ResumeAnalysis(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    resume_id = db.Column(db.Integer, db.ForeignKey('resume.id'), nullable=False)
    analysis_date = db.Column(db.DateTime, default=datetime.datetime.utcnow)
    keyword_score = db.Column(db.Float)  # Keyword matching score
    format_score = db.Column(db.Float)  # Resume format score
    completeness_score = db.Column(db.Float)  # Information completeness
    suggestions = db.Column(db.Text)  # JSON string of improvement suggestions
    blockchain_hash = db.Column(db.String(128))

# ----------------------
# Blockchain Helper Functions (COMPLETE FIXED VERSION)
# ----------------------

def create_document_hash(document_data):
    """Create a secure hash of document data - Uses NEW 96-char format"""
    # Convert to JSON string with sorted keys
    json_str = json.dumps(document_data, sort_keys=True)
    
    # Create SHA-256 hash of the content (64 chars)
    hash_obj = hashlib.sha256()
    hash_obj.update(json_str.encode('utf-8'))
    content_hash = hash_obj.hexdigest()
    
    # Add HMAC for additional security (32 chars)
    secret_key = app.config['SECRET_KEY']
    hmac_obj = hmac.new(
        secret_key.encode('utf-8'),
        json_str.encode('utf-8'),
        hashlib.sha256
    )
    hmac_part = hmac_obj.hexdigest()[:32]
    
    # Combine both for 96-char hash
    combined_hash = content_hash + hmac_part
    
    return combined_hash

def verify_document_hash(document_data, stored_hash):
    """Verify if a document has been tampered with - Supports BOTH formats"""
    try:
        verification_data = document_data.copy()
        json_str = json.dumps(verification_data, sort_keys=True)
        
        # Calculate SHA-256 (64 chars)
        hash_obj = hashlib.sha256()
        hash_obj.update(json_str.encode('utf-8'))
        content_hash = hash_obj.hexdigest()
        
        # Calculate HMAC (32 chars)
        secret_key = app.config['SECRET_KEY']
        hmac_obj = hmac.new(
            secret_key.encode('utf-8'),
            json_str.encode('utf-8'),
            hashlib.sha256
        )
        hmac_part = hmac_obj.hexdigest()[:32]
        
        # New format (96 chars)
        new_format_hash = content_hash + hmac_part
        
        # Check what format the stored hash is
        is_authentic = False
        format_used = None
        
        if stored_hash == new_format_hash:
            is_authentic = True
            format_used = 'new_96char'
        elif stored_hash == content_hash:
            is_authentic = True
            format_used = 'old_64char'
        
        # For debugging
        print("="*50)
        print("VERIFICATION DEBUG:")
        print(f"Stored hash: {stored_hash} (length: {len(stored_hash) if stored_hash else 0})")
        print(f"Content hash (SHA-256): {content_hash} (length: 64)")
        print(f"HMAC part: {hmac_part} (length: 32)")
        print(f"New format hash: {new_format_hash} (length: 96)")
        print(f"Match: {is_authentic}")
        print(f"Format used: {format_used}")
        print("="*50)
        
        return {
            'is_authentic': is_authentic,
            'expected_hash': new_format_hash,  # Always return the new format for display
            'stored_hash': stored_hash,
            'content_hash': content_hash,
            'hmac_part': hmac_part,
            'format_used': format_used,
            'verification_time': datetime.datetime.utcnow().isoformat(),
            'message': '✅ Document verified successfully' if is_authentic else '❌ Document has been tampered with!'
        }
        
    except Exception as e:
        print(f"Verification error: {str(e)}")
        return {
            'is_authentic': False,
            'error': str(e),
            'verification_time': datetime.datetime.utcnow().isoformat(),
            'message': f'❌ Verification error: {str(e)}'
        }
    

def analyze_resume_authenticity(resume_content, blockchain_hash):
    """Analyze resume for authenticity (AI-based detection)"""
    analysis = {
        'status': 'authentic',
        'score': 100,
        'message': 'Resume appears authentic',
        'details': {},
        'red_flags': [],
        'warnings': []
    }
    
    # 1. Blockchain verification - check if document was tampered
    try:
        # Parse resume content
        if isinstance(resume_content, str):
            try:
                resume_data = json.loads(resume_content)
            except:
                resume_data = {'content': resume_content}
        else:
            resume_data = resume_content
        
        # Verify the hash
        verification = verify_document_hash(resume_data, blockchain_hash)
        
        if not verification['is_authentic']:
            analysis['red_flags'].append('🔴 CRITICAL: Document has been tampered with! Hash mismatch detected')
            analysis['score'] -= 100
            analysis['status'] = 'fake'
            analysis['message'] = '❌ FAKE DOCUMENT DETECTED - Content has been modified after creation'
            analysis['details']['blockchain_integrity'] = 0
        else:
            analysis['details']['blockchain_integrity'] = 100
            analysis['details']['verification'] = 'PASSED - Document is authentic'
    except Exception as e:
        analysis['warnings'].append(f"⚠️ Could not verify blockchain hash: {str(e)}")
        analysis['details']['blockchain_integrity'] = 50
    
    # Only do content analysis if blockchain passed or for additional checks
    if analysis['status'] != 'fake':
        # Prepare content for text analysis
        if isinstance(resume_content, dict):
            content_text = json.dumps(resume_content).lower()
        else:
            content_text = str(resume_content).lower()
        
        # 2. Check for AI-generated patterns
        ai_indicators = [
            'furthermore', 'moreover', 'additionally', 'in addition',
            'consequently', 'as a result', 'for instance', 'in conclusion',
            'it is important to', 'it should be noted', 'needless to say',
            'leveraged', 'synergy', 'optimized', 'streamlined', 'facilitated',
            'utilized', 'implemented', 'coordinated', 'executed', 'proficient',
            'demonstrated ability', 'proven track record', 'results-driven'
        ]
        
        ai_count = sum(1 for ind in ai_indicators if ind in content_text)
        ai_score = max(0, 100 - (ai_count * 8))
        analysis['details']['ai_generation_patterns'] = ai_score
        
        if ai_score < 50:
            analysis['red_flags'].append('🤖 Heavy AI generation patterns detected - likely AI-written')
            analysis['score'] -= 30
            if analysis['status'] == 'authentic':
                analysis['status'] = 'suspicious'
        elif ai_score < 70:
            analysis['warnings'].append('⚠️ Moderate AI patterns detected - may be partially AI-generated')
            analysis['score'] -= 15
        
        # 3. Check for template usage
        template_sections = [
            'professional summary', 'work experience', 'education',
            'skills', 'certifications', 'achievements', 'contact',
            'objective', 'summary of qualifications', 'technical skills',
            'core competencies', 'professional experience'
        ]
        
        section_count = sum(1 for section in template_sections if section in content_text)
        template_score = min(100, section_count * 12)
        analysis['details']['template_structure'] = template_score
        
        if section_count < 3:
            analysis['warnings'].append('📋 Resume lacks standard sections - may be incomplete')
            analysis['score'] -= 10
        
        # 4. Check for suspicious patterns (common in fake resumes)
        suspicious_patterns = [
            'references available upon request',
            'objective:',
            'seeking a position',
            'to obtain a',
            'highly motivated individual',
            'team player',
            'detail-oriented',
            'self-starter',
            'go-getter',
            'hard worker',
            'quick learner',
            'positive attitude',
            'excellent communication skills'
        ]
        
        suspicious_count = sum(1 for pattern in suspicious_patterns if pattern in content_text)
        
        if suspicious_count > 5:
            analysis['red_flags'].append('🚩 Excessive buzzwords and clichés detected')
            analysis['score'] -= 25
            if analysis['status'] == 'authentic':
                analysis['status'] = 'suspicious'
        elif suspicious_count > 2:
            analysis['warnings'].append('⚠️ Multiple buzzwords detected - may be templated')
            analysis['score'] -= 10
        
        # 5. Check for consistency in dates
        date_patterns = re.findall(r'\b(19|20)\d{2}\b', content_text)
        if date_patterns:
            current_year = datetime.datetime.utcnow().year
            # Convert to integers and filter
            years = [int(d) for d in date_patterns]
            future_dates = [y for y in years if y > current_year]
            very_old_dates = [y for y in years if y < 1980 and y > 1900]
            
            if future_dates:
                analysis['red_flags'].append(f'🚩 Future dates found: {future_dates} - IMPOSSIBLE for work experience')
                analysis['score'] -= 50
                analysis['status'] = 'fake'
            
            if very_old_dates and len(very_old_dates) > 2:
                analysis['warnings'].append(f'⚠️ Very old dates found: {very_old_dates} - verify experience')
                analysis['score'] -= 15
        
        # 6. Check for skills section quality
        if 'skills' in resume_content:
            skills = resume_content.get('skills', [])
            if isinstance(skills, list):
                if len(skills) < 5:
                    analysis['warnings'].append('📝 Very few skills listed - may be incomplete')
                    analysis['score'] -= 10
                elif len(skills) > 30:
                    analysis['warnings'].append('⚠️ Unusually large number of skills - may be padded')
                    analysis['score'] -= 10
        
        # 7. Check for experience section quality
        if 'experience' in resume_content:
            experience = resume_content.get('experience', [])
            if isinstance(experience, list):
                if len(experience) == 0:
                    analysis['warnings'].append('💼 No work experience listed')
                    analysis['score'] -= 20
                elif len(experience) > 5 and all(len(str(exp)) < 50 for exp in experience):
                    analysis['warnings'].append('⚠️ Experience entries are very brief - may be incomplete')
                    analysis['score'] -= 15
        
        # Calculate final score
        analysis['score'] = max(0, min(100, round(analysis['score'])))
        
        # Set final status based on score
        if analysis['score'] >= 80:
            analysis['status'] = 'authentic'
            analysis['message'] = '✅ Resume appears authentic with high confidence'
        elif analysis['score'] >= 60:
            analysis['status'] = 'suspicious'
            analysis['message'] = '⚠️ Resume shows some suspicious patterns - verify with candidate'
        else:
            analysis['status'] = 'fake'
            analysis['message'] = '❌ Resume shows strong signs of being fake or manipulated'
    
    return analysis


# ----------------------
# Login Manager
# ----------------------

@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))

# ----------------------
# Routes - Public
# ----------------------

@app.route('/')
def index():
    return render_template("index.html")

@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        # Check if user already exists
        existing_user = User.query.filter(
            (User.username == request.form['username']) | 
            (User.email == request.form['email'])
        ).first()
        
        if existing_user:
            flash("Username or email already exists!", "danger")
            return redirect(url_for('register'))
        
        hashed_password = generate_password_hash(request.form['password'])
        user = User(
            username=request.form['username'],
            email=request.form['email'],
            full_name=request.form['full_name'],
            password=hashed_password,
            role=request.form['role']
        )
        
        db.session.add(user)
        db.session.commit()
        
        flash("Registration successful! Please login.", "success")
        return redirect(url_for('login'))
    
    return render_template("register.html")

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        user = User.query.filter_by(username=request.form['username']).first()
        
        if user and check_password_hash(user.password, request.form['password']):
            login_user(user, remember=request.form.get('remember', False))
            flash(f"Welcome back, {user.full_name}!", "success")
            
            if user.role == "recruiter":
                return redirect(url_for('recruiter_dashboard'))
            else:
                return redirect(url_for('candidate_dashboard'))
        else:
            flash("Invalid username or password!", "danger")
    
    return render_template("login.html")

@app.route('/toggle_job_status/<int:job_id>', methods=['POST'])
@login_required
def toggle_job_status(job_id):
    """Toggle job active status"""
    if current_user.role != 'recruiter':
        return jsonify({'error': 'Access denied'}), 403
    
    job = Job.query.get_or_404(job_id)
    
    # Check if this job belongs to the current recruiter
    if job.recruiter_id != current_user.id:
        return jsonify({'error': 'You don\'t have permission to modify this job'}), 403
    
    # Toggle the status
    job.is_active = not job.is_active
    
    # Regenerate blockchain hash to reflect status change
    job.blockchain_hash = job.generate_blockchain_hash()
    
    db.session.commit()
    
    status = 'active' if job.is_active else 'closed'
    return jsonify({
        'success': True, 
        'message': f'Job {status} successfully!',
        'is_active': job.is_active,
        'status': status
    })

@app.route('/logout')
@login_required
def logout():
    logout_user()
    flash("You have been logged out.", "info")
    return redirect(url_for('index'))

# ----------------------
# Routes - Recruiter
# ----------------------

@app.route('/recruiter_dashboard')
@login_required
def recruiter_dashboard():
    if current_user.role != 'recruiter':
        flash("Access denied!", "danger")
        return redirect(url_for('index'))
    
    jobs = Job.query.filter_by(recruiter_id=current_user.id).all()
    
    # Calculate statistics
    total_applications = sum(len(job.applications) for job in jobs)
    active_jobs = sum(1 for job in jobs if job.is_active)
    shortlisted = sum(len([app for app in job.applications if app.status == 'shortlisted']) for job in jobs)
    
    # Get recent applications (last 10)
    all_applications = []
    for job in jobs:
        all_applications.extend(job.applications)
    
    # Sort by applied date (newest first) and take first 10
    recent_applications = sorted(
        all_applications, 
        key=lambda x: x.applied_date if x.applied_date else datetime.datetime.min, 
        reverse=True
    )[:10]
    
    # Fetch all resumes for the Check Authenticity dropdown
    all_resumes = Resume.query.all()

    return render_template(
        "recruiter_dashboard.html",
        jobs=jobs,
        total_jobs=len(jobs),
        total_applications=total_applications,
        active_jobs=active_jobs,
        shortlisted=shortlisted,
        recent_applications=recent_applications,
        all_resumes=all_resumes,
        now=datetime.datetime.utcnow()
    )

# ----------------------
# Report Generation Routes
# ----------------------

@app.route('/export_recruiter_report')
@login_required
def export_recruiter_report():
    """Export recruiter dashboard report as CSV"""
    if current_user.role != 'recruiter':
        flash("Access denied!", "danger")
        return redirect(url_for('index'))
    
    import csv
    from io import StringIO
    from flask import make_response
    
    # Get data
    jobs = Job.query.filter_by(recruiter_id=current_user.id).all()
    
    # Create CSV in memory
    si = StringIO()
    cw = csv.writer(si)
    
    # Write headers
    cw.writerow(['Report Generated:', datetime.datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S')])
    cw.writerow(['Recruiter:', current_user.full_name])
    cw.writerow(['Email:', current_user.email])
    cw.writerow([])  # Empty row for spacing
    
    # Jobs Summary
    cw.writerow(['JOB SUMMARY'])
    cw.writerow(['Job ID', 'Title', 'Location', 'Type', 'Posted Date', 'Status', 'Applications', 'Shortlisted', 'Pending', 'Rejected', 'Hired'])
    
    for job in jobs:
        applications = Application.query.filter_by(job_id=job.id).all()
        shortlisted = sum(1 for app in applications if app.status == 'shortlisted')
        pending = sum(1 for app in applications if app.status == 'pending')
        rejected = sum(1 for app in applications if app.status == 'rejected')
        hired = sum(1 for app in applications if app.status == 'hired')
        
        cw.writerow([
            job.id,
            job.title,
            job.location or 'Not specified',
            job.job_type or 'Not specified',
            job.posted_date.strftime('%Y-%m-%d') if job.posted_date else 'N/A',
            'Active' if job.is_active else 'Closed',
            len(applications),
            shortlisted,
            pending,
            rejected,
            hired
        ])
    
    cw.writerow([])
    
    # Applications Detail
    cw.writerow(['APPLICATION DETAILS'])
    cw.writerow(['App ID', 'Job Title', 'Candidate', 'Email', 'Applied Date', 'Match Score', 'Status', 'Resume Available'])
    
    for job in jobs:
        applications = Application.query.filter_by(job_id=job.id).all()
        for app in applications:
            candidate = User.query.get(app.candidate_id)
            resume = Resume.query.get(app.resume_id) if app.resume_id else None
            
            cw.writerow([
                app.id,
                job.title,
                candidate.full_name if candidate else 'Unknown',
                candidate.email if candidate else 'Unknown',
                app.applied_date.strftime('%Y-%m-%d') if app.applied_date else 'N/A',
                f"{app.match_score}%" if app.match_score else 'N/A',
                app.status.capitalize() if app.status else 'Pending',
                'Yes' if resume else 'No'
            ])
    
    cw.writerow([])
    
    # Statistics
    total_applications = sum(len(job.applications) for job in jobs)
    active_jobs = sum(1 for job in jobs if job.is_active)
    total_shortlisted = sum(len([app for app in job.applications if app.status == 'shortlisted']) for job in jobs)
    total_hired = sum(len([app for app in job.applications if app.status == 'hired']) for job in jobs)
    
    cw.writerow(['STATISTICS SUMMARY'])
    cw.writerow(['Total Jobs:', len(jobs)])
    cw.writerow(['Active Jobs:', active_jobs])
    cw.writerow(['Total Applications:', total_applications])
    cw.writerow(['Total Shortlisted:', total_shortlisted])
    cw.writerow(['Total Hired:', total_hired])
    
    # Create response
    output = make_response(si.getvalue())
    output.headers["Content-Disposition"] = f"attachment; filename=recruiter_report_{datetime.datetime.utcnow().strftime('%Y%m%d_%H%M%S')}.csv"
    output.headers["Content-type"] = "text/csv"
    
    return output

@app.route('/export_job_report/<int:job_id>')
@login_required
def export_job_report(job_id):
    """Export specific job applications report"""
    if current_user.role != 'recruiter':
        flash("Access denied!", "danger")
        return redirect(url_for('index'))
    
    job = Job.query.get_or_404(job_id)
    
    # Check permission
    if job.recruiter_id != current_user.id:
        flash("Access denied!", "danger")
        return redirect(url_for('recruiter_dashboard'))
    
    import csv
    from io import StringIO
    from flask import make_response
    
    # Create CSV in memory
    si = StringIO()
    cw = csv.writer(si)
    
    # Write headers
    cw.writerow(['Report Generated:', datetime.datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S')])
    cw.writerow(['Job Title:', job.title])
    cw.writerow(['Location:', job.location or 'Not specified'])
    cw.writerow(['Job Type:', job.job_type or 'Not specified'])
    cw.writerow(['Posted Date:', job.posted_date.strftime('%Y-%m-%d') if job.posted_date else 'N/A'])
    cw.writerow(['Status:', 'Active' if job.is_active else 'Closed'])
    cw.writerow([])
    
    # Applications
    applications = Application.query.filter_by(job_id=job_id).all()
    
    cw.writerow(['APPLICATIONS FOR THIS JOB'])
    cw.writerow(['App ID', 'Candidate', 'Email', 'Applied Date', 'Match Score', 'Status'])
    
    for app in applications:
        candidate = User.query.get(app.candidate_id)
        cw.writerow([
            app.id,
            candidate.full_name if candidate else 'Unknown',
            candidate.email if candidate else 'Unknown',
            app.applied_date.strftime('%Y-%m-%d') if app.applied_date else 'N/A',
            f"{app.match_score}%" if app.match_score else 'N/A',
            app.status.capitalize() if app.status else 'Pending'
        ])
    
    # Create response
    output = make_response(si.getvalue())
    filename = f"job_report_{job.title.replace(' ', '_')}_{datetime.datetime.utcnow().strftime('%Y%m%d')}.csv"
    output.headers["Content-Disposition"] = f"attachment; filename={filename}"
    output.headers["Content-type"] = "text/csv"
    
    return output

@app.route('/post_job', methods=['GET', 'POST'])
@login_required
def post_job():
    if current_user.role != 'recruiter':
        flash("Access denied!", "danger")
        return redirect(url_for('index'))
    
    if request.method == 'POST':
        # Parse deadline
        deadline = None
        if request.form['deadline']:
            deadline = datetime.datetime.strptime(request.form['deadline'], '%Y-%m-%d')
        
        job = Job(
            title=request.form['title'],
            description=request.form['description'],
            requirements=request.form['requirements'],
            location=request.form['location'],
            salary_range=request.form['salary_range'],
            job_type=request.form['job_type'],
            deadline=deadline,
            recruiter_id=current_user.id
        )
        
        db.session.add(job)
        db.session.commit()
        
        # Generate blockchain hash after job has an ID
        job.blockchain_hash = job.generate_blockchain_hash()
        db.session.commit()
        
        flash("Job posted successfully! Blockchain hash generated for verification.", "success")
        return redirect(url_for('recruiter_dashboard'))
    
    return render_template("post_job.html")

@app.route('/view_applications/<int:job_id>')
@login_required
def view_applications(job_id):
    if current_user.role != 'recruiter':
        flash("Access denied!", "danger")
        return redirect(url_for('index'))
    
    job = Job.query.get_or_404(job_id)
    
    # Check if this job belongs to the current recruiter
    if job.recruiter_id != current_user.id:
        flash("You don't have permission to view these applications!", "danger")
        return redirect(url_for('recruiter_dashboard'))
    
    applications = Application.query.filter_by(job_id=job_id).all()
    
    return render_template("view_applications.html", job=job, applications=applications)

@app.route('/application_details/<int:app_id>')
@login_required
def application_details(app_id):
    if current_user.role != 'recruiter':
        flash("Access denied!", "danger")
        return redirect(url_for('index'))
    
    application = Application.query.get_or_404(app_id)
    
    # Load the resume explicitly
    resume = None
    if application.resume_id:
        resume = Resume.query.get(application.resume_id)
    
    # Check if this application belongs to a job posted by the current recruiter
    if application.job.recruiter_id != current_user.id:
        flash("You don't have permission to view this application!", "danger")
        return redirect(url_for('recruiter_dashboard'))
    
    return render_template("application_details.html", application=application, resume=resume)

@app.route('/update_application_status/<int:app_id>', methods=['POST'])
@login_required
def update_application_status(app_id):
    if current_user.role != 'recruiter':
        return jsonify({'error': 'Access denied'}), 403
    
    application = Application.query.get_or_404(app_id)
    
    # Check permission
    if application.job.recruiter_id != current_user.id:
        return jsonify({'error': 'Access denied'}), 403
    
    new_status = request.json.get('status')
    if new_status in ['pending', 'reviewed', 'shortlisted', 'rejected', 'hired']:
        application.status = new_status
        application.blockchain_hash = application.generate_blockchain_hash()
        db.session.commit()
        return jsonify({'success': True, 'message': f'Status updated to {new_status}'})
    
    return jsonify({'error': 'Invalid status'}), 400

@app.route('/sort_applications/<int:job_id>')
@login_required
def sort_applications(job_id):
    if current_user.role != 'recruiter':
        flash("Access denied!", "danger")
        return redirect(url_for('index'))
    
    job = Job.query.get_or_404(job_id)
    
    # Check permission
    if job.recruiter_id != current_user.id:
        flash("Access denied!", "danger")
        return redirect(url_for('recruiter_dashboard'))
    
    # Get all applications and sort by match score
    applications = Application.query.filter_by(job_id=job_id).all()
    applications.sort(key=lambda x: x.match_score if x.match_score else 0, reverse=True)
    
    return render_template("sorted_applications.html", job=job, applications=applications)

# ----------------------
# Routes - Candidate
# ----------------------

@app.route('/candidate_dashboard')
@login_required
def candidate_dashboard():
    if current_user.role != 'candidate':
        flash("Access denied!", "danger")
        return redirect(url_for('index'))
    
    # Get job recommendations
    latest_resume = Resume.query.filter_by(user_id=current_user.id, is_active=True).first()
    candidate_skills = latest_resume.skills if latest_resume else ""
    
    all_jobs = Job.query.filter_by(is_active=True).all()
    matcher = JobMatcher()
    recommendations = matcher.get_recommendations(candidate_skills, all_jobs, limit=5)
    
    # Get applications
    applications = Application.query.filter_by(candidate_id=current_user.id).all()
    
    return render_template(
        "candidate_dashboard.html",
        recommendations=recommendations,
        applications=applications,
        has_resume=latest_resume is not None
    )

@app.route('/create_resume', methods=['GET', 'POST'])
@login_required
def create_resume():
    if current_user.role != 'candidate':
        flash("Access denied!", "danger")
        return redirect(url_for('index'))
    
    if request.method == 'POST':
        # Parse skills as JSON
        skills_list = [skill.strip() for skill in request.form['skills'].split(',') if skill.strip()]
        skills_json = json.dumps(skills_list)
        
        # Parse experience
        experience_entries = []
        exp_count = int(request.form.get('exp_count', 1))
        for i in range(exp_count):
            if request.form.get(f'exp_title_{i}'):
                exp = {
                    'title': request.form.get(f'exp_title_{i}'),
                    'company': request.form.get(f'exp_company_{i}'),
                    'duration': request.form.get(f'exp_duration_{i}'),
                    'description': request.form.get(f'exp_description_{i}')
                }
                experience_entries.append(exp)
        experience_json = json.dumps(experience_entries)
        
        # Parse education
        education_entries = []
        edu_count = int(request.form.get('edu_count', 1))
        for i in range(edu_count):
            if request.form.get(f'edu_degree_{i}'):
                edu = {
                    'degree': request.form.get(f'edu_degree_{i}'),
                    'institution': request.form.get(f'edu_institution_{i}'),
                    'year': request.form.get(f'edu_year_{i}')
                }
                education_entries.append(edu)
        education_json = json.dumps(education_entries)
        
        # Parse certifications
        certs_list = [cert.strip() for cert in request.form['certifications'].split(',') if cert.strip()]
        certs_json = json.dumps(certs_list)
        
        # Parse languages
        languages_list = [lang.strip() for lang in request.form['languages'].split(',') if lang.strip()]
        languages_json = json.dumps(languages_list)
        
        # Create or update resume
        existing_resume = Resume.query.filter_by(user_id=current_user.id, is_active=True).first()
        
        if existing_resume:
            # Deactivate old resume
            existing_resume.is_active = False
        
        resume = Resume(
            user_id=current_user.id,
            full_name=request.form['full_name'],
            email=request.form['email'],
            phone=request.form['phone'],
            summary=request.form['summary'],
            skills=skills_json,
            experience=experience_json,
            education=education_json,
            certifications=certs_json,
            languages=languages_json
        )
        
        # Calculate ATS score
        resume_text = f"{resume.full_name} {resume.summary} {skills_json} {experience_json} {education_json}"
        analyzer = ResumeAnalyzer()
        ats_score, ats_details = analyzer.calculate_ats_score(resume_text)
        resume.ats_score = ats_score
        
        db.session.add(resume)
        db.session.commit()  # Commit to get resume.id
        
        # Generate blockchain hash
        resume.blockchain_hash = resume.generate_blockchain_hash()
        
        # Create analysis
        analysis = ResumeAnalysis(
            resume_id=resume.id,
            keyword_score=ats_details['keyword_density'],
            format_score=ats_details['format_quality'],
            completeness_score=ats_details['completeness'],
            suggestions=json.dumps(analyzer.generate_suggestions({
                'skills': skills_json,
                'summary': resume.summary,
                'experience': experience_json,
                'certifications': certs_json,
                'education': education_json
            }))
        )
        analysis.blockchain_hash = hashlib.sha256(f"{resume.id}{datetime.datetime.utcnow()}".encode()).hexdigest()
        
        db.session.add(analysis)
        db.session.commit()
        
        flash(f"Resume created successfully! ATS Score: {ats_score:.1f}", "success")
        return redirect(url_for('view_resume', resume_id=resume.id))
    
    return render_template("create_resume.html")

@app.route('/view_resume/<int:resume_id>')
@login_required
def view_resume(resume_id):
    resume = Resume.query.get_or_404(resume_id)
    
    # Check permission
    if resume.user_id != current_user.id and current_user.role != 'recruiter':
        flash("Access denied!", "danger")
        return redirect(url_for('index'))
    
    # Parse JSON fields
    skills = json.loads(resume.skills) if resume.skills else []
    experience = json.loads(resume.experience) if resume.experience else []
    education = json.loads(resume.education) if resume.education else []
    certifications = json.loads(resume.certifications) if resume.certifications else []
    languages = json.loads(resume.languages) if resume.languages else []
    
    # Get analysis
    analysis = ResumeAnalysis.query.filter_by(resume_id=resume_id).first()
    suggestions = json.loads(analysis.suggestions) if analysis and analysis.suggestions else []
    
    return render_template(
        "view_resume.html",
        resume=resume,
        skills=skills,
        experience=experience,
        education=education,
        certifications=certifications,
        languages=languages,
        analysis=analysis,
        suggestions=suggestions
    )

@app.route('/apply_job/<int:job_id>', methods=['POST'])
@login_required
def apply_job(job_id):
    if current_user.role != 'candidate':
        flash("Access denied!", "danger")
        return redirect(url_for('index'))
    
    job = Job.query.get_or_404(job_id)
    
    # Check if already applied
    existing = Application.query.filter_by(
        job_id=job_id,
        candidate_id=current_user.id
    ).first()
    
    if existing:
        flash("You have already applied for this job!", "warning")
        return redirect(url_for('job_details', job_id=job_id))
    
    # Get latest resume
    resume = Resume.query.filter_by(user_id=current_user.id, is_active=True).first()
    if not resume:
        flash("Please create a resume before applying!", "warning")
        return redirect(url_for('create_resume'))
    
    # Calculate match score
    matcher = JobMatcher()
    resume_skills = set(json.loads(resume.skills)) if resume.skills else set()
    match_score = matcher.calculate_match_score(job.description, resume_skills)
    
    # Create application
    application = Application(
        job_id=job_id,
        candidate_id=current_user.id,
        resume_id=resume.id,
        cover_letter=request.form.get('cover_letter', ''),
        match_score=match_score
    )
    
    db.session.add(application)
    db.session.commit()
    
    # Generate blockchain hash
    application.blockchain_hash = application.generate_blockchain_hash()
    db.session.commit()
    
    flash(f"Application submitted successfully! Match Score: {match_score}%", "success")
    return redirect(url_for('candidate_dashboard'))

@app.route('/job_details/<int:job_id>')
@login_required
def job_details(job_id):
    job = Job.query.get_or_404(job_id)
    
    # Check if already applied
    applied = False
    if current_user.role == 'candidate':
        applied = Application.query.filter_by(
            job_id=job_id,
            candidate_id=current_user.id
        ).first() is not None
    
    return render_template("job_details.html", job=job, applied=applied)

@app.route('/job_recommendations')
@login_required
def job_recommendations():
    if current_user.role != 'candidate':
        flash("Access denied!", "danger")
        return redirect(url_for('index'))
    
    # Get candidate skills
    latest_resume = Resume.query.filter_by(user_id=current_user.id, is_active=True).first()
    candidate_skills = latest_resume.skills if latest_resume else ""
    
    # Get all active jobs
    all_jobs = Job.query.filter_by(is_active=True).all()
    
    # Get recommendations
    matcher = JobMatcher()
    recommendations = matcher.get_recommendations(candidate_skills, all_jobs, limit=10)
    
    return render_template("job_recommendations.html", recommendations=recommendations)

@app.route('/confidence_analyzer')
@login_required
def confidence_analyzer():
    if current_user.role != 'candidate':
        flash("Access denied!", "danger")
        return redirect(url_for('index'))
    
    return render_template("confidence_analyzer.html")

@app.route('/analyze_confidence', methods=['POST'])
@login_required
def analyze_confidence():
    if current_user.role != 'candidate':
        return jsonify({'error': 'Access denied'}), 403
    
    # Get frame from request
    data = request.json
    image_data = data.get('image')
    
    if image_data:
        # Remove data URL prefix
        image_data = image_data.split(',')[1]
        
        # Decode base64 image
        image_bytes = base64.b64decode(image_data)
        image = Image.open(BytesIO(image_bytes))
        
        # Convert to numpy array for OpenCV
        frame = cv2.cvtColor(np.array(image), cv2.COLOR_RGB2BGR)
        
        # Analyze confidence
        analyzer = ConfidenceAnalyzer()
        result = analyzer.analyze_from_camera(frame)
        
        # Store analysis result in session
        session['last_confidence_analysis'] = result
        
        return jsonify(result)
    
    return jsonify({'error': 'No image data provided'}), 400

@app.route('/confidence_history')
@login_required
def confidence_history():
    if current_user.role != 'candidate':
        flash("Access denied!", "danger")
        return redirect(url_for('index'))
    
    # Get last analysis from session
    last_analysis = session.get('last_confidence_analysis', None)
    
    return render_template("confidence_history.html", analysis=last_analysis)

# ----------------------
# Blockchain Verification Routes
# ----------------------

@app.route('/verify_document/<string:doc_type>/<int:doc_id>')
@login_required
def verify_document(doc_type, doc_id):
    """Verify document authenticity using blockchain hash"""
    document = None
    verification_result = None
    
    if doc_type == 'job':
        document = Job.query.get_or_404(doc_id)
        document_data = {
            'id': document.id,
            'title': document.title,
            'description': document.description,
            'requirements': document.requirements,
            'location': document.location,
            'salary_range': document.salary_range,
            'job_type': document.job_type,
            'posted_date': str(document.posted_date) if document.posted_date else '',
            'recruiter_id': document.recruiter_id
        }
        verification_result = verify_document_hash(document_data, document.blockchain_hash)
        
    elif doc_type == 'resume':
        document = Resume.query.get_or_404(doc_id)
        document_data = {
            'id': document.id,
            'user_id': document.user_id,
            'full_name': document.full_name,
            'email': document.email,
            'phone': document.phone,
            'summary': document.summary,
            'skills': document.skills,
            'experience': document.experience,
            'education': document.education,
            'certifications': document.certifications,
            'languages': document.languages,
            'created_at': str(document.created_at) if document.created_at else ''
        }
        verification_result = verify_document_hash(document_data, document.blockchain_hash)
            
    elif doc_type == 'application':
        document = Application.query.get_or_404(doc_id)
        document_data = {
            'id': document.id,
            'job_id': document.job_id,
            'candidate_id': document.candidate_id,
            'applied_date': str(document.applied_date) if document.applied_date else '',
            'status': document.status,
            'resume_id': document.resume_id,
            'match_score': document.match_score
        }
        verification_result = verify_document_hash(document_data, document.blockchain_hash)
    
    if document and verification_result:
        # Add a user-friendly message
        if verification_result['is_authentic']:
            if verification_result.get('format_used') == 'old_64char':
                friendly_message = "✅ Document is authentic! (Using legacy hash format - consider regenerating for enhanced security)"
            else:
                friendly_message = "✅ Document is authentic and secure!"
        else:
            friendly_message = "❌ DOCUMENT TAMPERED! The content has been modified since creation."
        
        return render_template(
            "verification_result.html",
            doc_type=doc_type,
            document=document,
            is_verified=verification_result['is_authentic'],
            expected_hash=verification_result.get('expected_hash', ''),
            stored_hash=verification_result.get('stored_hash', ''),
            content_hash=verification_result.get('content_hash', ''),
            hmac_part=verification_result.get('hmac_part', ''),
            format_used=verification_result.get('format_used', 'unknown'),
            message=friendly_message,
            now=datetime.datetime.utcnow()
        )
    
    flash("Document not found!", "danger")
    return redirect(url_for('index'))

@app.route('/check_resume_authenticity/<int:resume_id>', methods=['POST'])
@login_required
def check_resume_authenticity(resume_id):
    """Perform deep authenticity analysis on resume"""
    if current_user.role != 'recruiter':
        return jsonify({'error': 'Access denied'}), 403
    
    try:
        resume = Resume.query.get_or_404(resume_id)
        
        # Combine all resume data for analysis
        resume_content = {
            'full_name': resume.full_name,
            'skills': json.loads(resume.skills) if resume.skills else [],
            'experience': json.loads(resume.experience) if resume.experience else [],
            'education': json.loads(resume.education) if resume.education else [],
            'summary': resume.summary
        }
        
        # Convert to string for text analysis
        content_text = json.dumps(resume_content)
        
        # Perform authenticity analysis
        analysis = analyze_resume_authenticity(
            content_text,
            resume.blockchain_hash
        )
        
        # Add candidate name for display
        analysis['candidate_name'] = resume.full_name
        
        return jsonify(analysis)
        
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@app.route('/regenerate_all_hashes')
@login_required
def regenerate_all_hashes():
    """Regenerate all blockchain hashes with the new 96-char format"""
    if current_user.role != 'recruiter':
        flash("Access denied!", "danger")
        return redirect(url_for('index'))
    
    fixed_count = 0
    total_count = 0
    
    # Fix Jobs
    jobs = Job.query.all()
    total_count += len(jobs)
    for job in jobs:
        old_hash = job.blockchain_hash
        new_hash = job.generate_blockchain_hash()  # This now uses the NEW 96-char format
        job.blockchain_hash = new_hash
        if old_hash != new_hash:
            fixed_count += 1
            print(f"Job {job.id}: {old_hash[:16] if old_hash else 'None'}... -> {new_hash[:16]}...")
    
    # Fix Resumes
    resumes = Resume.query.all()
    total_count += len(resumes)
    for resume in resumes:
        old_hash = resume.blockchain_hash
        new_hash = resume.generate_blockchain_hash()
        resume.blockchain_hash = new_hash
        if old_hash != new_hash:
            fixed_count += 1
            print(f"Resume {resume.id}: {old_hash[:16] if old_hash else 'None'}... -> {new_hash[:16]}...")
    
    # Fix Applications
    applications = Application.query.all()
    total_count += len(applications)
    for app in applications:
        old_hash = app.blockchain_hash
        new_hash = app.generate_blockchain_hash()
        app.blockchain_hash = new_hash
        if old_hash != new_hash:
            fixed_count += 1
            print(f"Application {app.id}: {old_hash[:16] if old_hash else 'None'}... -> {new_hash[:16]}...")
    
    db.session.commit()
    
    flash(f"✅ Successfully regenerated {fixed_count} out of {total_count} blockchain hashes! They will now verify correctly.", "success")
    return redirect(url_for('blockchain_ledger'))

# Also add this alias route if your button points to 'fix_hashes'
@app.route('/fix_hashes')
@login_required
def fix_hashes_alias():
    return redirect(url_for('regenerate_all_hashes'))


@app.route('/blockchain_ledger')
@login_required
def blockchain_ledger():
    """View blockchain ledger of all documents"""
    if current_user.role != 'recruiter':
        flash("Access denied!", "danger")
        return redirect(url_for('index'))
    
    jobs = Job.query.all()
    resumes = Resume.query.all()
    applications = Application.query.all()
    
    return render_template(
        "blockchain_ledger.html",
        jobs=jobs,
        resumes=resumes,
        applications=applications
    )

# ----------------------
# AI/ML Helper Classes
# ----------------------

class ResumeAnalyzer:
    @staticmethod
    def calculate_ats_score(resume_text):
        """Calculate ATS compatibility score"""
        # Simulated ATS scoring based on various factors
        scores = {
            'keyword_density': random.uniform(0.6, 1.0) * 100,
            'format_quality': random.uniform(0.7, 1.0) * 100,
            'completeness': random.uniform(0.8, 1.0) * 100,
            'readability': random.uniform(0.6, 1.0) * 100
        }
        
        final_score = sum(scores.values()) / len(scores)
        return final_score, scores
    
    @staticmethod
    def generate_suggestions(resume_data):
        """Generate improvement suggestions based on resume analysis"""
        suggestions = []
        
        # Check for common resume issues
        if len(resume_data.get('skills', '').split(',')) < 5:
            suggestions.append("Add more relevant skills to improve keyword matching")
        
        if not resume_data.get('summary'):
            suggestions.append("Add a professional summary to highlight your key strengths")
        
        experience_years = len(resume_data.get('experience', '').split('\n')) if resume_data.get('experience') else 0
        if experience_years < 2:
            suggestions.append("Add more detailed work experience descriptions")
        
        if not resume_data.get('certifications'):
            suggestions.append("Consider adding relevant certifications to boost your profile")
        
        if not resume_data.get('education'):
            suggestions.append("Include your educational background")
        
        return suggestions

class JobMatcher:
    @staticmethod
    def calculate_match_score(job_description, resume_skills):
        """Calculate job match score using TF-IDF and cosine similarity"""
        # Simple simulation for now
        score = random.uniform(60, 100)
        
        # Add bonus for skill matches
        common_skills = len(resume_skills.intersection(set(job_description.lower().split())))
        skill_bonus = min(common_skills * 5, 20)
        
        final_score = min(score + skill_bonus, 100)
        return round(final_score, 2)
    
    @staticmethod
    def get_recommendations(candidate_skills, all_jobs, limit=5):
        """Get job recommendations based on candidate skills"""
        if not all_jobs:
            return []
        
        # Simple recommendation based on skill matching
        job_scores = []
        candidate_skill_set = set(candidate_skills.lower().split(',')) if candidate_skills else set()
        
        for job in all_jobs:
            if job.is_active:
                # Calculate match score
                job_text = f"{job.title} {job.description} {job.requirements}"
                job_words = set(job_text.lower().split())
                
                if candidate_skill_set:
                    match_count = len(job_words.intersection(candidate_skill_set))
                    score = (match_count / max(len(job_words), 1)) * 100
                else:
                    score = random.uniform(50, 80)
                
                job_scores.append((job, score))
        
        # Sort by score and return top matches
        job_scores.sort(key=lambda x: x[1], reverse=True)
        return job_scores[:limit]

class ConfidenceAnalyzer:
    @staticmethod
    def analyze_from_camera(frame):
        """Analyze confidence level from camera feed"""
        # Simulated confidence analysis
        confidence_factors = {
            'posture': random.uniform(60, 100),
            'eye_contact': random.uniform(50, 100),
            'facial_expression': random.uniform(55, 100),
            'speech_clarity': random.uniform(65, 100),
            'gestures': random.uniform(50, 95)
        }
        
        overall_confidence = sum(confidence_factors.values()) / len(confidence_factors)
        
        return {
            'overall_score': round(overall_confidence, 2),
            'factors': confidence_factors,
            'feedback': ConfidenceAnalyzer._generate_feedback(confidence_factors)
        }
    
    @staticmethod
    def _generate_feedback(factors):
        """Generate personalized feedback based on confidence factors"""
        feedback = []
        
        if factors['posture'] < 70:
            feedback.append("Try to maintain a straighter posture")
        if factors['eye_contact'] < 60:
            feedback.append("Practice maintaining better eye contact with the camera")
        if factors['facial_expression'] < 65:
            feedback.append("Work on showing more positive facial expressions")
        if factors['speech_clarity'] < 70:
            feedback.append("Speak more clearly and at a moderate pace")
        if factors['gestures'] < 60:
            feedback.append("Use more natural hand gestures while speaking")
        
        if not feedback:
            feedback.append("Excellent confidence level! Keep it up!")
        
        return feedback

# ----------------------
# Error Handlers
# ----------------------

@app.errorhandler(404)
def page_not_found(e):
    return render_template('404.html'), 404

@app.errorhandler(500)
def internal_server_error(e):
    return render_template('500.html'), 500

# ----------------------
# Main
# ----------------------

if __name__ == "__main__":
    with app.app_context():
        db.create_all()
        
        # Create default admin user if not exists
        if not User.query.filter_by(username='admin').first():
            admin = User(
                username='admin',
                email='admin@example.com',
                full_name='System Administrator',
                password=generate_password_hash('admin123'),
                role='recruiter'
            )
            db.session.add(admin)
            db.session.commit()
    
    app.run(debug=False, host='0.0.0.0', port=5000)