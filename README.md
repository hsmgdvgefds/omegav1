# VPS Manager

A full-featured VPS management website built with Flask, Docker, and modern web technologies.

## Features

- **User Authentication**: Register and login system with secure password hashing
- **Admin Panel**: Create and manage VPS instances for users
- **User Dashboard**: View and manage your VPS instances
- **Docker Integration**: Automated VPS creation using Docker containers
- **SSH Access**: sshx-based SSH access to VPS instances
- **Real-time Status**: Auto-refreshing VPS status monitoring

## Default Credentials

- **Admin Username**: admin
- **Admin Password**: admin123

## Setup

### Prerequisites

- Python 3.8+
- Docker installed and running

### Installation

1. Clone the repository:
```bash
cd vps-manager
```

2. Run the setup script:
```bash
./setup.sh
```

3. Start the server:
```bash
python app.py
```

4. Visit http://localhost:5000

## Manual Setup

If you prefer manual setup:

1. Install Python dependencies:
```bash
pip install -r requirements.txt
```

2. Build Docker images:
```bash
docker build -f Dockerfile.ubuntu -t vps-ubuntu:latest .
docker build -f Dockerfile.debian -t vps-debian:latest .
```

3. Run the application:
```bash
python app.py
```

## Usage

### For Admins

1. Login with admin credentials
2. Go to Admin Panel
3. Click "Create VPS"
4. Select a user, OS type, and specifications
5. The VPS will be created and assigned to the user

### For Users

1. Register an account
2. Login to your dashboard
3. View your VPS instances
4. Start, stop, restart, or delete your VPS
5. Copy SSH commands to connect

## Project Structure

```
vps-manager/
├── app.py                 # Flask backend
├── requirements.txt       # Python dependencies
├── setup.sh              # Setup script
├── Dockerfile.ubuntu     # Ubuntu VPS image
├── Dockerfile.debian     # Debian VPS image
├── templates/            # HTML templates
│   ├── index.html
│   ├── login.html
│   ├── register.html
│   ├── dashboard.html
│   ├── vps_detail.html
│   └── admin.html
└── static/
    ├── css/
    │   └── style.css
    └── js/
        └── main.js
```

## API Endpoints

- `GET /` - Home page
- `GET /login` - Login page
- `POST /login` - Process login
- `GET /register` - Register page
- `POST /register` - Process registration
- `GET /dashboard` - User dashboard
- `GET /vps/<id>` - VPS detail page
- `POST /vps/<id>/start` - Start VPS
- `POST /vps/<id>/stop` - Stop VPS
- `POST /vps/<id>/restart` - Restart VPS
- `POST /vps/<id>/regen-ssh` - Regenerate SSH
- `POST /vps/<id>/delete` - Delete VPS
- `GET /admin` - Admin panel
- `POST /admin/create-vps` - Create VPS (admin)
- `POST /admin/delete-vps/<id>` - Delete VPS (admin)
- `GET /api/vps/<id>/status` - Get VPS status (API)
