from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, EmailStr
from passlib.context import CryptContext
from fastapi.middleware.cors import CORSMiddleware

app = FastAPI()

# This is the "Security Guard" that lets your HTML talk to Python
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")
db_users = {}

class UserAuth(BaseModel):
    email: EmailStr
    password: str

@app.get("/")
def home():
    return {"message": "Server is Online"}

@app.post("/signup")
async def signup(user: UserAuth):
    if user.email in db_users:
        raise HTTPException(status_code=400, detail="User already exists")
    db_users[user.email] = pwd_context.hash(user.password)
    return {"message": "Account created successfully!"}

@app.post("/login")
async def login(user: UserAuth):
    if user.email not in db_users or not pwd_context.verify(user.password, db_users[user.email]):
        raise HTTPException(status_code=400, detail="Wrong email or password")
    return {"message": "Login successful!"}