from flask import Flask, render_template, redirect, url_for, request, flash
from flask_login import LoginManager, login_user, login_required, logout_user, current_user
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
from forms import RegisterForm, LoginForm
from models import db, User, Student
import os

app = Flask(__name__, instance_relative_config=True)
app.config['SECRET_KEY'] = 'additional-secret-key'
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///' + os.path.join(app.instance_path, 'additional.db')
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
app.config['UPLOAD_FOLDER'] = os.path.join(app.static_folder, 'uploads')

ALLOWED_EXT = {'png', 'jpg', 'jpeg'}
ALLOWED_MIME = {'image/png', 'image/jpeg'}

db.init_app(app)
login_manager = LoginManager(app)
login_manager.login_view = 'login'

@login_manager.user_loader
def load_user(user_id):
    return db.session.get(User, int(user_id))

@app.route('/')
def home():
    return render_template('home.html')

@app.route('/register', methods=['GET', 'POST'])
def register():
    form = RegisterForm()
    if form.validate_on_submit():
        if User.query.filter_by(email=form.email.data).first():
            flash("Email already registered.")
            return redirect(url_for('register'))
        user = User(
            email=form.email.data,
            password=generate_password_hash(form.password.data),
            role=form.role.data
        )
        db.session.add(user)
        db.session.commit()
        flash(f"Registered successfully as {user.role.upper()}!")
        return redirect(url_for('login'))
    return render_template('register.html', form=form)

@app.route('/login', methods=['GET', 'POST'])
def login():
    form = LoginForm()
    if form.validate_on_submit():
        user = User.query.filter_by(email=form.email.data).first()
        if user and check_password_hash(user.password, form.password.data):
            login_user(user)
            flash(f"Logged in as {user.email} ({user.role.upper()}).")
            return redirect(url_for('dashboard'))
        flash("Invalid credentials.")
    return render_template('login.html', form=form)

@app.route('/logout')
@login_required
def logout():
    logout_user()
    flash("Logged out.")
    return redirect(url_for('home'))

@app.route('/dashboard', methods=['GET', 'POST'])
@login_required
def dashboard():
    user = db.session.get(User, current_user.id)
    if request.method == 'POST':
        user.display_name = request.form.get('display_name', '').strip()
        file = request.files.get('profile_pic')
        if file and file.filename:
            ext = file.filename.rsplit('.', 1)[-1].lower() if '.' in file.filename else ''
            if ext not in ALLOWED_EXT or file.mimetype not in ALLOWED_MIME:
                flash("Invalid file! Only .jpg, .png, and .jpeg images are allowed.")
                return redirect(url_for('dashboard'))
            filename = secure_filename(f"user_{user.id}_{file.filename}")
            os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)
            file.save(os.path.join(app.config['UPLOAD_FOLDER'], filename))
            user.image_filename = filename
        db.session.commit()
        flash("Profile updated successfully!")
        return redirect(url_for('dashboard'))
    return render_template('dashboard.html')

@app.route('/students')
@login_required
def students():
    all_students = Student.query.order_by(Student.full_name).all()
    return render_template('students.html', students=all_students)

@app.route('/add-student', methods=['POST'])
@login_required
def add_student():
    if current_user.role != 'admin':
        flash("Access Denied: Only Admin users can add students.")
        return redirect(url_for('students'))
    s = Student(full_name=request.form['name'], email=request.form['email'])
    db.session.add(s)
    db.session.commit()
    flash("Student added.")
    return redirect(url_for('students'))

@app.route('/delete-student/<int:id>')
@login_required
def delete_student(id):
    if current_user.role != 'admin':
        flash("Access Denied: Only Admin users can delete students.")
        return redirect(url_for('students'))
    s = db.session.get(Student, id)
    if s:
        db.session.delete(s)
        db.session.commit()
        flash("Student deleted.")
    return redirect(url_for('students'))

if __name__ == '__main__':
    os.makedirs(app.instance_path, exist_ok=True)
    with app.app_context():
        db.create_all()
    app.run(debug=True)
