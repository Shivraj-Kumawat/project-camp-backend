import { Router } from "express";

import {
    registerUser,
    loginUser,
    getCurrentUser,
    refreshAccessToken,
    logoutUser
} from "../controllers/auth.controllers.js";

import { verifyJWT } from "../middlewares/auth.middlewares.js";

const router = Router();

// Public routes
router.post("/register", registerUser);
router.post("/login", loginUser);
router.post("/refresh-token", refreshAccessToken);

// Protected routes
router.post("/logout", verifyJWT, logoutUser);
router.get("/current-user", verifyJWT, getCurrentUser);

export default router;