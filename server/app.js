require("dotenv").config();
const express = require("express");
const session = require("express-session");
const RedisStore = require("connect-redis").RedisStore; 
const cors = require("cors");
const csrf = require("csurf");

const connectDB = require("./config/db");
const redisClient = require("./config/redis");
const authRoutes = require("./routes/auth");

const app = express();
const PORT = process.env.PORT || 5000;

app.use(express.json());
app.use(cors({ origin: "http://localhost:5173", credentials: true }));


app.use(
  session({
    store: new RedisStore({ client: redisClient }), // v9 style
    secret: process.env.SESSION_SECRET,
    resave: false,
    saveUninitialized: false,
    cookie: {
      httpOnly: true,
      secure: false, // change to true when HTTPS
      maxAge: 1000 * 60 * 60,
    },
  })
);

const csrfProtection = csrf();
app.use((req, res, next) => {
  if (["/api/auth/login", "/api/auth/register", "/api/auth/logout"].includes(req.path)) {
    return next();
  }
  return csrfProtection(req, res, next);
});

app.get("/api/csrf-token", (req, res) => {
  res.json({ csrfToken: req.csrfToken() });
});

app.use("/api/auth", authRoutes);

const server = async () => {
  try {
    await connectDB(process.env.MONGO_URI);
    app.listen(PORT, () => console.log(` Server running on port ${PORT}`));
  } catch (error) {
    console.error("Error connecting to the database:", error);
  }
};
server();
