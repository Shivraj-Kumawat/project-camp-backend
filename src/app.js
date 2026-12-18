import express from "express";
const app = express();
app.get("/",(req,res) =>{
    res.send("Welcome to Project Camp Backend");
});

export default app;