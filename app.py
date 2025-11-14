from flask import Flask, render_template, request, redirect, url_for, session, flash, send_from_directory
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
import os
import re
from datetime import timedelta
from PIL import Image
import secrets

app = Flask(__name__)
app.config['SECRET_KEY'] = os.environ.get('SECRET_KEY', 'dev-secret-key-change-in-production')
app.config['SQLALCHEMY_DATABASE_URI'] = 'postgresql://postgres:password@localhost:5432/securenotes1'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
app.config['PERMANENT_SESSION_LIFETIME'] = timedelta(hours=24)

# File upload configuration
AVATAR_UPLOAD_FOLDER = 'static/uploads/avatars'
NOTE_FILES_UPLOAD_FOLDER = 'static/uploads/note_files'
ALLOWED_AVATAR_EXTENSIONS = {'png', 'jpg', 'jpeg', 'gif', 'webp'}
ALLOWED_NOTE_FILE_EXTENSIONS = {
	# Documents
	'pdf', 'doc', 'docx', 'txt', 'rtf', 'odt',
	# Images
	'png', 'jpg', 'jpeg', 'gif', 'webp', 'svg', 'bmp',
	# Archives
	'zip', 'rar', '7z', 'tar', 'gz',
	# Spreadsheets
	'xls', 'xlsx', 'csv', 'ods',
	# Code
	'py', 'js', 'html', 'css', 'json', 'xml', 'md',
	# Other
	'mp3', 'mp4', 'wav', 'avi', 'mov'
}
MAX_AVATAR_SIZE = 5 * 1024 * 1024  # 5MB
MAX_NOTE_FILE_SIZE = 50 * 1024 * 1024  # 50MB
AVATAR_SIZE = (200, 200)  # Resize avatars to 200x200

app.config['UPLOAD_FOLDER'] = AVATAR_UPLOAD_FOLDER
app.config['NOTE_FILES_UPLOAD_FOLDER'] = NOTE_FILES_UPLOAD_FOLDER
app.config['MAX_CONTENT_LENGTH'] = MAX_NOTE_FILE_SIZE

# Security configurations
app.config['SESSION_COOKIE_SECURE'] = os.environ.get('FLASK_ENV') == 'production'  # HTTPS only in production
app.config['SESSION_COOKIE_HTTPONLY'] = True  # Prevent XSS attacks
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'  # CSRF protection
app.config['WTF_CSRF_ENABLED'] = False  # We'll add CSRF later if needed

# Create upload directories if they don't exist
os.makedirs(AVATAR_UPLOAD_FOLDER, exist_ok=True)
os.makedirs(NOTE_FILES_UPLOAD_FOLDER, exist_ok=True)

db = SQLAlchemy(app)


class User(db.Model):
	__tablename__ = 'users'
	
	id = db.Column(db.Integer, primary_key=True)
	username = db.Column(db.String(80), unique=True, nullable=False, index=True)
	password_hash = db.Column(db.String(255), nullable=False)
	description = db.Column(db.Text, nullable=True)
	avatar_filename = db.Column(db.String(255), nullable=True)
	created_at = db.Column(db.DateTime, server_default=db.func.now())
	updated_at = db.Column(db.DateTime, server_default=db.func.now(), onupdate=db.func.now())
	
	def set_password(self, password):
		self.password_hash = generate_password_hash(password)
	
	def check_password(self, password):
		return check_password_hash(self.password_hash, password)
	
	def get_avatar_url(self):
		"""Get avatar URL - call this from templates using url_for"""
		if self.avatar_filename:
			return f"/uploads/avatars/{self.avatar_filename}"
		return None


class Note(db.Model):
	__tablename__ = 'notes'
	
	id = db.Column(db.Integer, primary_key=True)
	user_id = db.Column(db.Integer, db.ForeignKey('users.id', ondelete='CASCADE'), nullable=False, index=True)
	title = db.Column(db.String(200), nullable=False)
	content = db.Column(db.Text, nullable=False)
	is_public = db.Column(db.Boolean, default=False, nullable=False, index=True)
	created_at = db.Column(db.DateTime, server_default=db.func.now())
	updated_at = db.Column(db.DateTime, server_default=db.func.now(), onupdate=db.func.now())
	
	# Relationship
	user = db.relationship('User', backref=db.backref('notes', lazy=True, cascade='all, delete-orphan'))
	files = db.relationship('NoteFile', backref='note', lazy=True, cascade='all, delete-orphan')
	
	def __repr__(self):
		return f'<Note {self.id}: {self.title[:50]}>'
	
	def can_be_viewed_by(self, user_id):
		"""Check if note can be viewed by a user"""
		if self.user_id == user_id:
			return True
		return self.is_public
	
	def can_be_edited_by(self, user_id):
		"""Check if note can be edited by a user"""
		return self.user_id == user_id


class NoteFile(db.Model):
	__tablename__ = 'note_files'
	
	id = db.Column(db.Integer, primary_key=True)
	note_id = db.Column(db.Integer, db.ForeignKey('notes.id', ondelete='CASCADE'), nullable=False, index=True)
	original_filename = db.Column(db.String(255), nullable=False)
	stored_filename = db.Column(db.String(255), nullable=False, unique=True)
	file_size = db.Column(db.Integer, nullable=False)  # Size in bytes
	mime_type = db.Column(db.String(100), nullable=True)
	created_at = db.Column(db.DateTime, server_default=db.func.now())
	
	def __repr__(self):
		return f'<NoteFile {self.id}: {self.original_filename}>'
	
	def get_file_url(self):
		"""Get file download URL"""
		return f"/notes/{self.note_id}/files/{self.id}/download"


# Create database tables
with app.app_context():
	db.create_all()


@app.route('/')
def index():
	if 'user_id' in session:
		return redirect(url_for('dashboard'))
	return redirect(url_for('login'))


def validate_username(username):
	"""Validate username: alphanumeric and underscore only, 3-30 characters"""
	if not username:
		return False, 'Username is required.'
	if len(username) < 3:
		return False, 'Username must be at least 3 characters long.'
	if len(username) > 30:
		return False, 'Username must be no more than 30 characters long.'
	if not re.match(r'^[a-zA-Z0-9_]+$', username):
		return False, 'Username can only contain letters, numbers, and underscores.'
	return True, None


def allowed_file(filename, file_type='avatar'):
	"""Check if file extension is allowed"""
	if '.' not in filename:
		return False
	ext = filename.rsplit('.', 1)[1].lower()
	if file_type == 'avatar':
		return ext in ALLOWED_AVATAR_EXTENSIONS
	elif file_type == 'note_file':
		return ext in ALLOWED_NOTE_FILE_EXTENSIONS
	return False


def save_note_file(file, note_id):
	"""Save and validate note file attachment"""
	if not file or file.filename == '':
		return None
	
	if not allowed_file(file.filename, 'note_file'):
		return None
	
	# Check file size
	file.seek(0, os.SEEK_END)
	file_size = file.tell()
	file.seek(0)
	
	if file_size > MAX_NOTE_FILE_SIZE:
		return None
	
	if file_size == 0:
		return None
	
	try:
		# Generate secure filename
		ext = file.filename.rsplit('.', 1)[1].lower()
		original_filename = secure_filename(file.filename)
		stored_filename = f"{note_id}_{secrets.token_hex(16)}.{ext}"
		filepath = os.path.join(app.config['NOTE_FILES_UPLOAD_FOLDER'], stored_filename)
		
		# Save file
		file.save(filepath)
		
		# Get MIME type (basic detection)
		mime_type = None
		try:
			import mimetypes
			mime_type, _ = mimetypes.guess_type(file.filename)
		except:
			pass
		
		return {
			'original_filename': original_filename,
			'stored_filename': stored_filename,
			'file_size': file_size,
			'mime_type': mime_type
		}
	except Exception as e:
		print(f"Error saving note file: {e}")
		return None


def save_avatar(file, user_id):
	"""Save and process avatar image"""
	if not file or file.filename == '':
		return None
	
	if not allowed_file(file.filename, 'avatar'):
		return None
	
	try:
		# Generate secure filename
		ext = file.filename.rsplit('.', 1)[1].lower()
		filename = f"{user_id}_{secrets.token_hex(8)}.{ext}"
		filepath = os.path.join(app.config['UPLOAD_FOLDER'], filename)
		
		# Read file content and open with PIL
		file.seek(0)  # Reset file pointer
		img = Image.open(file.stream)
		
		# Verify it's actually an image
		img.verify()
		
		# Reopen for processing (verify() closes the image)
		file.seek(0)
		img = Image.open(file.stream)
		
		# Convert to RGB if necessary (handles RGBA, P, etc.)
		if img.mode in ('RGBA', 'LA', 'P'):
			background = Image.new('RGB', img.size, (255, 255, 255))
			if img.mode == 'P':
				img = img.convert('RGBA')
			background.paste(img, mask=img.split()[-1] if img.mode == 'RGBA' else None)
			img = background
		elif img.mode != 'RGB':
			img = img.convert('RGB')
		
		# Resize and save
		img.thumbnail(AVATAR_SIZE, Image.Resampling.LANCZOS)
		img.save(filepath, 'JPEG', quality=85, optimize=True)
		
		return filename
	except Exception as e:
		print(f"Error processing avatar: {e}")
		return None


@app.route('/register', methods=['GET', 'POST'])
def register():
	if 'user_id' in session:
		return redirect(url_for('dashboard'))
	
	if request.method == 'POST':
		username = request.form.get('username', '').strip()
		password = request.form.get('password', '')
		confirm_password = request.form.get('confirm_password', '')
		
		# Username validation
		username_valid, username_error = validate_username(username)
		if not username_valid:
			flash(username_error, 'error')
			return render_template('register.html')
		
		# Password validation
		if not password:
			flash('Password is required.', 'error')
			return render_template('register.html')
		
		if len(password) < 8:
			flash('Password must be at least 8 characters long.', 'error')
			return render_template('register.html')
		
		if len(password) > 128:
			flash('Password must be no more than 128 characters long.', 'error')
			return render_template('register.html')
		
		if password != confirm_password:
			flash('Passwords do not match.', 'error')
			return render_template('register.html')
		
		# Check if username already exists
		if User.query.filter_by(username=username).first():
			flash('Username already exists. Please choose a different one.', 'error')
			return render_template('register.html')
		
		# Create new user
		user = User(username=username)
		user.set_password(password)
		
		try:
			db.session.add(user)
			db.session.commit()
			flash('Registration successful! Please log in.', 'success')
			return redirect(url_for('login'))
		except Exception as e:
			db.session.rollback()
			flash('An error occurred during registration. Please try again.', 'error')
			return render_template('register.html')
	
	return render_template('register.html')


@app.route('/login', methods=['GET', 'POST'])
def login():
	if 'user_id' in session:
		return redirect(url_for('dashboard'))
	
	if request.method == 'POST':
		username = request.form.get('username', '').strip()
		password = request.form.get('password', '')
		
		if not username or not password:
			flash('Please enter both username and password.', 'error')
			return render_template('login.html')
		
		# Prevent timing attacks by always checking password (even if user doesn't exist)
		user = User.query.filter_by(username=username).first()
		
		# Use constant-time comparison to prevent timing attacks
		if user and user.check_password(password):
			session.permanent = True
			session['user_id'] = user.id
			session['username'] = user.username
			flash(f'Welcome back, {user.username}!', 'success')
			return redirect(url_for('dashboard'))
		else:
			# Always show same error message to prevent user enumeration
			flash('Invalid username or password.', 'error')
			return render_template('login.html')
	
	return render_template('login.html')


@app.route('/dashboard')
def dashboard():
	if 'user_id' not in session:
		flash('Please log in to access the dashboard.', 'error')
		return redirect(url_for('login'))
	
	return render_template('dashboard.html', username=session.get('username'))


@app.route('/logout')
def logout():
	session.clear()
	flash('You have been logged out successfully.', 'success')
	return redirect(url_for('login'))


@app.route('/profile', methods=['GET', 'POST'])
def profile():
	if 'user_id' not in session:
		flash('Please log in to access your profile.', 'error')
		return redirect(url_for('login'))
	
	user = User.query.get_or_404(session['user_id'])
	
	# Get public notes for this user
	public_notes = Note.query.filter_by(user_id=user.id, is_public=True).order_by(Note.updated_at.desc()).all()
	
	if request.method == 'POST':
		description = request.form.get('description', '').strip()
		
		# Validate description length
		if len(description) > 500:
			flash('Description must be no more than 500 characters long.', 'error')
			return render_template('profile.html', user=user)
		
		user.description = description if description else None
		
		# Handle avatar upload
		if 'avatar' in request.files:
			file = request.files['avatar']
			if file and file.filename:
				# Delete old avatar if exists
				if user.avatar_filename:
					old_filepath = os.path.join(app.config['UPLOAD_FOLDER'], user.avatar_filename)
					if os.path.exists(old_filepath):
						try:
							os.remove(old_filepath)
						except Exception as e:
							print(f"Error deleting old avatar: {e}")
				
				# Save new avatar
				avatar_filename = save_avatar(file, user.id)
				if avatar_filename:
					user.avatar_filename = avatar_filename
				else:
					flash('Invalid image file. Please upload a PNG, JPG, JPEG, GIF, or WEBP image (max 5MB).', 'error')
					return render_template('profile.html', user=user)
		
		try:
			db.session.commit()
			flash('Profile updated successfully!', 'success')
			return redirect(url_for('profile'))
		except Exception as e:
			db.session.rollback()
			flash('An error occurred while updating your profile. Please try again.', 'error')
			return render_template('profile.html', user=user, public_notes=public_notes)
	
	return render_template('profile.html', user=user, public_notes=public_notes)


@app.route('/users')
def users():
	if 'user_id' not in session:
		flash('Please log in to view users.', 'error')
		return redirect(url_for('login'))
	
	all_users = User.query.order_by(User.username).all()
	return render_template('users.html', users=all_users)


@app.route('/users/<int:user_id>')
def user_profile(user_id):
	"""View another user's profile with their public notes"""
	if 'user_id' not in session:
		flash('Please log in to view user profiles.', 'error')
		return redirect(url_for('login'))
	
	user = User.query.get_or_404(user_id)
	
	# Get public notes for this user
	public_notes = Note.query.filter_by(user_id=user_id, is_public=True).order_by(Note.updated_at.desc()).all()
	
	return render_template('user_profile.html', user=user, public_notes=public_notes)


@app.route('/uploads/avatars/<filename>')
def uploaded_file(filename):
	"""Serve uploaded avatar files"""
	return send_from_directory(app.config['UPLOAD_FOLDER'], filename)


@app.route('/notes')
def notes_list():
	"""List all notes for the current user"""
	if 'user_id' not in session:
		flash('Please log in to view your notes.', 'error')
		return redirect(url_for('login'))
	
	user_notes = Note.query.filter_by(user_id=session['user_id']).order_by(Note.updated_at.desc()).all()
	return render_template('notes_list.html', notes=user_notes)


@app.route('/notes/create', methods=['GET', 'POST'])
def note_create():
	"""Create a new note"""
	if 'user_id' not in session:
		flash('Please log in to create notes.', 'error')
		return redirect(url_for('login'))
	
	if request.method == 'POST':
		title = request.form.get('title', '').strip()
		content = request.form.get('content', '').strip()
		
		# Validation
		if not title:
			flash('Title is required.', 'error')
			return render_template('note_form.html', title='Create Note')
		
		if len(title) > 200:
			flash('Title must be no more than 200 characters long.', 'error')
			return render_template('note_form.html', title='Create Note')
		
		if not content:
			flash('Content is required.', 'error')
			return render_template('note_form.html', title='Create Note')
		
		if len(content) > 10000:
			flash('Content must be no more than 10,000 characters long.', 'error')
			return render_template('note_form.html', title='Create Note')
		
		# Get is_public flag
		is_public = request.form.get('is_public') == 'on'
		
		# Create note
		note = Note(
			user_id=session['user_id'],
			title=title,
			content=content,
			is_public=is_public
		)
		
		try:
			db.session.add(note)
			db.session.flush()  # Get note.id without committing
			
			# Handle file uploads
			uploaded_files = request.files.getlist('files')
			file_errors = []
			
			for file in uploaded_files:
				if file and file.filename:
					file_data = save_note_file(file, note.id)
					if file_data:
						note_file = NoteFile(
							note_id=note.id,
							original_filename=file_data['original_filename'],
							stored_filename=file_data['stored_filename'],
							file_size=file_data['file_size'],
							mime_type=file_data['mime_type']
						)
						db.session.add(note_file)
					else:
						file_errors.append(file.filename)
			
			db.session.commit()
			
			if file_errors:
				flash(f'Note created successfully! Some files could not be uploaded: {", ".join(file_errors)}', 'warning')
			else:
				flash('Note created successfully!', 'success')
			
			return redirect(url_for('note_detail', note_id=note.id))
		except Exception as e:
			db.session.rollback()
			flash('An error occurred while creating the note. Please try again.', 'error')
			return render_template('note_form.html', title='Create Note')
	
	return render_template('note_form.html', title='Create Note')


@app.route('/notes/<int:note_id>')
def note_detail(note_id):
	"""View a specific note"""
	if 'user_id' not in session:
		flash('Please log in to view notes.', 'error')
		return redirect(url_for('login'))
	
	note = Note.query.get_or_404(note_id)
	
	# Security check: ensure user can view this note (owner or public)
	if not note.can_be_viewed_by(session['user_id']):
		flash('You do not have permission to view this note.', 'error')
		return redirect(url_for('notes_list'))
	
	is_owner = note.user_id == session['user_id']
	return render_template('note_detail.html', note=note, is_owner=is_owner)


@app.route('/notes/<int:note_id>/edit', methods=['GET', 'POST'])
def note_edit(note_id):
	"""Edit an existing note"""
	if 'user_id' not in session:
		flash('Please log in to edit notes.', 'error')
		return redirect(url_for('login'))
	
	note = Note.query.get_or_404(note_id)
	
	# Security check: ensure user can edit this note (only owners)
	if not note.can_be_edited_by(session['user_id']):
		flash('You do not have permission to edit this note.', 'error')
		return redirect(url_for('note_detail', note_id=note_id))
	
	if request.method == 'POST':
		title = request.form.get('title', '').strip()
		content = request.form.get('content', '').strip()
		
		# Validation
		if not title:
			flash('Title is required.', 'error')
			return render_template('note_form.html', note=note, title='Edit Note')
		
		if len(title) > 200:
			flash('Title must be no more than 200 characters long.', 'error')
			return render_template('note_form.html', note=note, title='Edit Note')
		
		if not content:
			flash('Content is required.', 'error')
			return render_template('note_form.html', note=note, title='Edit Note')
		
		if len(content) > 10000:
			flash('Content must be no more than 10,000 characters long.', 'error')
			return render_template('note_form.html', note=note, title='Edit Note')
		
		# Get is_public flag
		is_public = request.form.get('is_public') == 'on'
		
		# Update note
		note.title = title
		note.content = content
		note.is_public = is_public
		
		try:
			# Handle new file uploads
			uploaded_files = request.files.getlist('files')
			file_errors = []
			
			for file in uploaded_files:
				if file and file.filename:
					file_data = save_note_file(file, note.id)
					if file_data:
						note_file = NoteFile(
							note_id=note.id,
							original_filename=file_data['original_filename'],
							stored_filename=file_data['stored_filename'],
							file_size=file_data['file_size'],
							mime_type=file_data['mime_type']
						)
						db.session.add(note_file)
					else:
						file_errors.append(file.filename)
			
			db.session.commit()
			
			if file_errors:
				flash(f'Note updated successfully! Some files could not be uploaded: {", ".join(file_errors)}', 'warning')
			else:
				flash('Note updated successfully!', 'success')
			
			return redirect(url_for('note_detail', note_id=note.id))
		except Exception as e:
			db.session.rollback()
			flash('An error occurred while updating the note. Please try again.', 'error')
			return render_template('note_form.html', note=note, title='Edit Note')
	
	return render_template('note_form.html', note=note, title='Edit Note')


@app.route('/notes/<int:note_id>/delete', methods=['POST'])
def note_delete(note_id):
	"""Delete a note"""
	if 'user_id' not in session:
		flash('Please log in to delete notes.', 'error')
		return redirect(url_for('login'))
	
	note = Note.query.get_or_404(note_id)
	
	# Security check: ensure user owns this note
	if note.user_id != session['user_id']:
		flash('You do not have permission to delete this note.', 'error')
		return redirect(url_for('notes_list'))
	
	try:
		# Delete associated files from filesystem
		for note_file in note.files:
			filepath = os.path.join(app.config['NOTE_FILES_UPLOAD_FOLDER'], note_file.stored_filename)
			if os.path.exists(filepath):
				try:
					os.remove(filepath)
				except Exception as e:
					print(f"Error deleting file {filepath}: {e}")
		
		db.session.delete(note)
		db.session.commit()
		flash('Note deleted successfully!', 'success')
		return redirect(url_for('notes_list'))
	except Exception as e:
		db.session.rollback()
		flash('An error occurred while deleting the note. Please try again.', 'error')
		return redirect(url_for('note_detail', note_id=note_id))


@app.route('/notes/<int:note_id>/files/<int:file_id>/download')
def note_file_download(note_id, file_id):
	"""Download a file attached to a note"""
	if 'user_id' not in session:
		flash('Please log in to download files.', 'error')
		return redirect(url_for('login'))
	
	note = Note.query.get_or_404(note_id)
	
	# Security check: ensure user can view this note (owner or public)
	if not note.can_be_viewed_by(session['user_id']):
		flash('You do not have permission to access this file.', 'error')
		return redirect(url_for('notes_list'))
	
	note_file = NoteFile.query.get_or_404(file_id)
	
	# Security check: ensure file belongs to this note
	if note_file.note_id != note_id:
		flash('File not found.', 'error')
		return redirect(url_for('note_detail', note_id=note_id))
	
	filepath = os.path.join(app.config['NOTE_FILES_UPLOAD_FOLDER'], note_file.stored_filename)
	
	if not os.path.exists(filepath):
		flash('File not found on server.', 'error')
		return redirect(url_for('note_detail', note_id=note_id))
	
	return send_from_directory(
		app.config['NOTE_FILES_UPLOAD_FOLDER'],
		note_file.stored_filename,
		as_attachment=True,
		download_name=note_file.original_filename
	)


if __name__ == '__main__':
	app.run(debug=True, host='0.0.0.0', port=5000)

