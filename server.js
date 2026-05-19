import express from "express";
import bcrypt from "bcrypt";
import jwt from "jsonwebtoken";
import "dotenv/config";

const app = express();

const PORT = process.env.PORT || 5678;
const JWT_SECRET = process.env.JWT_SECRET;
const JWT_EXPIRES_IN = process.env.JWT_EXPIRES_IN || "1h";

if (!JWT_SECRET) {
  throw new Error("JWT_SECRET is missing in .env file");
}

app.use(express.json());

app.use((req, res, next) => {
  console.log("REQUEST:", req.method, JSON.stringify(req.originalUrl));
  next();});

// In‑memory users store
const users = [];

// Init default users with hashed passwords
async function initUsers() {
  const adminPassword = await bcrypt.hash("admin123", 10);
  const userPassword = await bcrypt.hash("user123", 10);

  users.push(
    {
      id: 1,
      username: "admin",
      email: "admin@example.com",
      password: adminPassword,
      role: "admin",
    },
    {
      id: 2,
      username: "user",
      email: "user@example.com",
      password: userPassword,
      role: "user",
    },
  );
}

function createToken(user) {
  return jwt.sign(
    {
      id: user.id,
      username: user.username,
      role: user.role,
    },
    JWT_SECRET,
    {
      expiresIn: JWT_EXPIRES_IN,
    },
  );
}

function authenticateJWT(req, res, next) {
  const authHeader = req.headers.authorization;

  if (!authHeader) {
    return res.status(401).json({
      message: "Authorization header is missing",
    });
  }

  const [scheme, token] = authHeader.split(" ");

  if (scheme !== "Bearer" || !token) {
    return res.status(401).json({
      message: "Invalid authorization format. Use: Bearer <token>",
    });
  }

  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    req.user = decoded;
    next();
  } catch (error) {
    return res.status(403).json({
      message: "Invalid or expired token",
    });
  }
}

function authorizeRole(...allowedRoles) {
  return function (req, res, next) {
    if (!req.user) {
      return res.status(401).json({
        message: "User is not authenticated",
      });
    }

    if (!allowedRoles.includes(req.user.role)) {
      return res.status(403).json({
        message: "Access denied. Insufficient permissions",
      });
    }

    next();
  };
}

function isValidEmail(email) {
  const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
  return emailRegex.test(email);
}

app.get("/", (req, res) => {
  res.status(200).json({
    message: "JWT user account routes API is running",
  });
});

app.get("/users", authenticateJWT, authorizeRole("admin"), (req, res) => {
  const safeUsers = users.map((user) => ({
    id: user.id,
    username: user.username,
    email: user.email,
    role: user.role,
  }));

  res.status(200).json({
    users: safeUsers,
  });
});

app.post("/register", async (req, res) => {
  try {
    const { username, email, password } = req.body;

    if (!username || !email || !password) {
      return res.status(400).json({
        message: "Username, email and password are required",
      });
    }

    if (!isValidEmail(email)) {
      return res.status(400).json({
        message: "Invalid email format",
      });
    }

    const emailAlreadyExists = users.some((user) => user.email === email);

    if (emailAlreadyExists) {
      return res.status(409).json({
        message: "Email is already in use",
      });
    }

    const hashedPassword = await bcrypt.hash(password, 10);

    const newUser = {
      id: users.length + 1,
      username,
      email,
      password: hashedPassword,
      role: "user",
    };

    users.push(newUser);

    return res.status(201).json({
      message: "User registered successfully",
      user: {
        id: newUser.id,
        username: newUser.username,
        email: newUser.email,
        role: newUser.role,
      },
    });
  } catch (error) {
    return res.status(500).json({
      message: "Internal server error",
    });
  }
});

app.post("/login", async (req, res) => {
  try {
    const { email, password } = req.body;

    if (!email || !password) {
      return res.status(400).json({
        message: "Email and password are required",
      });
    }

    const user = users.find((currentUser) => currentUser.email === email);

    if (!user) {
      return res.status(401).json({
        message: "Invalid email or password",
      });
    }

    const isPasswordValid = await bcrypt.compare(password, user.password);

    if (!isPasswordValid) {
      return res.status(401).json({
        message: "Invalid email or password",
      });
    }

    const token = createToken(user);

    return res.status(200).json({
      message: "Login successful",
      token,
      user: {
        id: user.id,
        username: user.username,
        email: user.email,
        role: user.role,
      },
    });
  } catch (error) {
    return res.status(500).json({
      message: "Internal server error",
    });
  }
});

app.put("/update-email", authenticateJWT, (req, res) => {
  try {
    const { newEmail } = req.body;

    if (!newEmail) {
      return res.status(400).json({
        message: "New email is required",
      });
    }

    if (!isValidEmail(newEmail)) {
      return res.status(400).json({
        message: "Invalid email format",
      });
    }

    const emailAlreadyExists = users.some(
      (user) => user.email === newEmail && user.id !== req.user.id,
    );

    if (emailAlreadyExists) {
      return res.status(409).json({
        message: "Email is already in use",
      });
    }

    const user = users.find((currentUser) => currentUser.id === req.user.id);

    if (!user) {
      return res.status(404).json({
        message: "User not found",
      });
    }

    user.email = newEmail;

    return res.status(200).json({
      message: "Email updated successfully",
      user: {
        id: user.id,
        username: user.username,
        email: user.email,
        role: user.role,
      },
    });
  } catch (error) {
    return res.status(500).json({
      message: "Internal server error",
    });
  }
});

app.delete("/delete-account", authenticateJWT, (req, res) => {
  try {
    const userIndex = users.findIndex(
      (currentUser) => currentUser.id === req.user.id,
    );

    if (userIndex === -1) {
      return res.status(404).json({
        message: "User not found",
      });
    }

    const deletedUser = users.splice(userIndex, 1)[0];

    return res.status(200).json({
      message: "Account deleted successfully",
      user: {
        id: deletedUser.id,
        username: deletedUser.username,
        email: deletedUser.email,
        role: deletedUser.role,
      },
    });
  } catch (error) {
    return res.status(500).json({
      message: "Internal server error",
    });
  }
});

app.patch(
  "/update-role",
  authenticateJWT,
  authorizeRole("admin"),
  (req, res) => {
    try {
      const { userId, newRole } = req.body;

      const allowedRoles = ["user", "admin"];

      if (!userId || !newRole) {
        return res.status(400).json({
          message: "User ID and new role are required",
        });
      }

      if (!allowedRoles.includes(newRole)) {
        return res.status(400).json({
          message: "Invalid role. Allowed roles: user, admin",
        });
      }

      const user = users.find(
        (currentUser) => currentUser.id === Number(userId),
      );

      if (!user) {
        return res.status(404).json({
          message: "User not found",
        });
      }

      user.role = newRole;

      return res.status(200).json({
        message: "Role updated successfully",
        user: {
          id: user.id,
          username: user.username,
          email: user.email,
          role: user.role,
        },
      });
    } catch (error) {
      return res.status(500).json({
        message: "Internal server error",
      });
    }
  },
);

app.post("/refresh-token", authenticateJWT, (req, res) => {
  try {
    const user = users.find((currentUser) => currentUser.id === req.user.id);

    if (!user) {
      return res.status(404).json({
        message: "User not found",
      });
    }

    const newToken = createToken(user);

    return res.status(200).json({
      message: "Token refreshed successfully",
      token: newToken,
    });
  } catch (error) {
    return res.status(500).json({
      message: "Internal server error",
    });
  }
});

app.use((req, res) => {
  res.status(404).json({
    message: "Route not found",
  });
});

async function start() {
  await initUsers();
  app.listen(PORT, () => {
    console.log(`Server is running on http://localhost:${PORT}`);
  });
}

start();
