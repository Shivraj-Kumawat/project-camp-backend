import express from "express";
import cookieParser from "cookie-parser";
import authRouter from "./routes/auth.routes.js";
const app = express();
app.use(cookieParser());
app.use(express.json());
app.use("/api/v1/auth", authRouter);
app.get("/",(req,res) =>{
    res.send("Welcome to Project Camp Backend");
});

export default app;