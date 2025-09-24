import os
from fastapi import FastAPI, Depends, HTTPException, status
from sqlalchemy import create_engine, Column, Integer, String
from sqlalchemy.orm import sessionmaker, declarative_base, Session
from passlib.context import CryptContext
import jwt
from datetime import datetime, timedelta
from pydantic import BaseModel, EmailStr
from fastapi.middleware.cors import CORSMiddleware   

# Leer URL de base de datos desde variable de entorno
DATABASE_URL = os.getenv(
    "DATABASE_URL",
    "postgresql://postgres:PCsTpUmDOZBIxrfBAjxnFcxGptdjqxDv@postgres.railway.internal:5432/railway"
)

# Configuración de la base de datos
engine = create_engine(DATABASE_URL)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()

# Modelo User
class User(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True, index=True)
    username = Column(String, unique=True, index=True, nullable=False)
    hashed_password = Column(String, nullable=False)

# Crear tablas (si no existen)
Base.metadata.create_all(bind=engine)

app = FastAPI()

# ✅ Habilitar CORS
origins = [
    "https://fundacion-instituto-profesional-duoc-uc.github.io",  # tu GitHub Pages
    "http://localhost:5500",  # opcional para pruebas locales
]

app.add_middleware(
    CORSMiddleware,
    allow_origins=origins,        # dominios permitidos
    allow_credentials=True,
    allow_methods=["*"],          # GET, POST, etc.
    allow_headers=["*"],          # Authorization, Content-Type, etc.
)

# Contexto para hashing de contraseñas
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

# Configuración JWT
SECRET_KEY = "du0c20andres"  # 
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 30

# Pydantic Schemas
class UserCreate(BaseModel):
    username: EmailStr   # fuerza que sea un correo válido
    password: str

class UserLogin(BaseModel):
    username: str
    password: str

# Funciones auxiliares
def get_password_hash(password):
    return pwd_context.hash(password)

def verify_password(plain_password, hashed_password):
    return pwd_context.verify(plain_password, hashed_password)

def create_access_token(data: dict, expires_delta: timedelta | None = None):
    to_encode = data.copy()
    expire = datetime.utcnow() + (expires_delta or timedelta(minutes=15))
    to_encode.update({"exp": expire})
    encoded_jwt = jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)
    return encoded_jwt

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

# Validar dominios permitidos
ALLOWED_DOMAINS = ["duocuc.cl", "duoc.cl", "profesor.duoc.cl"]

def is_allowed_email(email: str) -> bool:
    return any(email.endswith("@" + domain) for domain in ALLOWED_DOMAINS)

# Endpoints

@app.post("/register")
def register(user: UserCreate, db: Session = Depends(get_db)):
    if not is_allowed_email(user.username):
        raise HTTPException(
            status_code=400,
            detail="El correo debe pertenecer a los dominios permitidos: @duocuc.cl, @duoc.cl, @profesor.duoc.cl"
        )

    db_user = db.query(User).filter(User.username == user.username).first()
    if db_user:
        raise HTTPException(status_code=400, detail="El correo ya está registrado")

    hashed_password = get_password_hash(user.password)
    new_user = User(username=user.username, hashed_password=hashed_password)
    db.add(new_user)
    db.commit()
    db.refresh(new_user)
    return {"msg": "Usuario registrado correctamente"}

@app.post("/login")
def login(user: UserLogin, db: Session = Depends(get_db)):
    db_user = db.query(User).filter(User.username == user.username).first()
    if not db_user or not verify_password(user.password, db_user.hashed_password):
        raise HTTPException(status_code=400, detail="Usuario o contraseña incorrectos")

    access_token = create_access_token(
        data={"sub": db_user.username},
        expires_delta=timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    )
    return {"access_token": access_token, "token_type": "bearer"}
