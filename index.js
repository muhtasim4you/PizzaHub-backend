import "dotenv/config";
import cors from "cors";
import express from "express";
import { createHmac, timingSafeEqual } from "node:crypto";
import { createRemoteJWKSet, jwtVerify } from "jose";
import { MongoClient, ObjectId } from "mongodb";
import { fileURLToPath } from "node:url";
import path from "node:path";
import Stripe from "stripe";

const app = express();
const port = Number(process.env.PORT || 8000);
const frontendUrl =
    process.env.CLIENT_URL ||
    process.env.FRONTEND_URL ||
    process.env.BETTER_AUTH_URL ||
    "http://localhost:3000";
const databaseName = process.env.MONGODB_DATABASE || "pizzahub";
let client;
let db;
let jwks;

app.disable("x-powered-by");
app.use(
    cors({
        origin(origin, callback) {
            callback(null, !origin || origin === frontendUrl);
        },
        credentials: true,
        methods: ["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
        allowedHeaders: ["Content-Type", "Authorization"],
    }),
);
app.use(
    "/api/subscription/webhook",
    express.raw({ type: "application/json", limit: "1mb" }),
);
app.use(express.json({ limit: "1mb" }));

function getDatabase() {
    if (!db) {
        throw new Error("Database is not connected");
    }

    return db;
}

function sendError(res, status, message) {
    return res.status(status).json({ message });
}

function validObjectId(id) {
    return typeof id === "string" && /^[a-f\d]{24}$/i.test(id);
}

export function getUserIdFilter(id) {
    const candidates = [{ _id: id }, { id }];

    if (validObjectId(id)) {
        candidates.push({ _id: new ObjectId(id) });
    }

    return { $or: candidates };
}

export function getOrdersFilter(user) {
    if (user.role === "admin") {
        return {};
    }
    if (user.role === "vendor") {
        return { vendorId: user.id };
    }
    if (user.role === "customer") {
        return { customerId: user.id };
    }

    return null;
}

export function getVendorMenuLimit(isPremium) {
    return isPremium ? Infinity : 3;
}

export function verifyStripeSignature(payload, signatureHeader, secret, now = Date.now()) {
    if (!Buffer.isBuffer(payload) || !signatureHeader || !secret) {
        return false;
    }

    const parts = signatureHeader.split(",").map((part) => part.split("=", 2));
    const timestamp = Number(parts.find(([key]) => key === "t")?.[1]);
    const signatures = parts
        .filter(([key]) => key === "v1")
        .map(([, value]) => value);

    if (
        !Number.isInteger(timestamp) ||
        Math.abs(Math.floor(now / 1000) - timestamp) > 300 ||
        signatures.length === 0
    ) {
        return false;
    }

    const expected = createHmac("sha256", secret)
        .update(`${timestamp}.`)
        .update(payload)
        .digest();

    return signatures.some((signature) => {
        if (!/^[a-f\d]{64}$/i.test(signature)) {
            return false;
        }
        return timingSafeEqual(expected, Buffer.from(signature, "hex"));
    });
}

function serializeOrder(order) {
    const {
        _id,
        customerId,
        customerEmail,
        vendorId,
        ...publicOrder
    } = order;

    return { ...publicOrder, id: _id.toString() };
}

function serializeUser(user) {
    return {
        id: String(user._id ?? user.id),
        name: user.name || "",
        email: user.email || "",
        image: user.image || "",
        role: user.role || "customer",
        businessName: user.businessName || "",
        blocked: user.blocked === true,
        isPremium: user.isPremium === true,
        subscriptionStatus: user.subscriptionStatus || "free",
        createdAt: user.createdAt,
    };
}

function escapeRegex(value) {
    return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function serialize(document) {
    if (!document) {
        return null;
    }

    const { _id, ownerId, ...item } = document;
    return { ...item, id: _id.toString() };
}

function getImageUrls(body) {
    const value = body.images || body.imageUrl || body.image;
    const images = Array.isArray(value) ? value : [value];

    if (
        images.length === 0 ||
        images.some((image) => typeof image !== "string" || !image.trim())
    ) {
        return null;
    }

    try {
        for (const image of images) {
            const url = new URL(image);
            if (url.protocol !== "http:" && url.protocol !== "https:") {
                return null;
            }
        }
    } catch {
        return null;
    }

    return images;
}

async function attachStoredUser(req, res, id) {
    const storedUser = await getDatabase()
        .collection("user")
        .findOne(getUserIdFilter(String(id)));

    if (!storedUser) {
        sendError(res, 401, "The authenticated user no longer exists.");
        return false;
    }
    if (storedUser.blocked === true) {
        sendError(res, 403, "This account has been blocked.");
        return false;
    }

    req.user = {
        id: String(storedUser._id ?? storedUser.id ?? id),
        role: storedUser.role || "customer",
        email: storedUser.email,
        name: storedUser.name,
        image: storedUser.image,
        businessName: storedUser.businessName,
        isPremium: storedUser.isPremium === true,
        subscriptionStatus: storedUser.subscriptionStatus || "free",
        stripeCustomerId: storedUser.stripeCustomerId,
    };
    return true;
}

async function authenticate(req, res, next) {
    const authorization = req.get("authorization");

    if (authorization?.startsWith("Bearer ")) {
        let payload;
        try {
            const jwksUrl = new URL(
                process.env.BETTER_AUTH_JWKS_URL || "/api/auth/jwks",
                frontendUrl,
            );
            jwks ??= createRemoteJWKSet(jwksUrl);
            const verified = await jwtVerify(
                authorization.slice("Bearer ".length),
                jwks,
            );
            payload = verified.payload;
        } catch {
            return sendError(res, 401, "Invalid or expired authentication token.");
        }

        const tokenUser =
            payload.user && typeof payload.user === "object" ? payload.user : {};
        const id = payload.sub || payload.userId || tokenUser.id || payload.id;
        if (!id) {
            return sendError(res, 401, "Invalid authentication token.");
        }

        try {
            if (!(await attachStoredUser(req, res, id))) {
                return;
            }
            return next();
        } catch (error) {
            return next(error);
        }
    }

    const cookie = req.get("cookie");
    if (!cookie) {
        return sendError(res, 401, "Authentication is required.");
    }

    try {
        const sessionResponse = await fetch(
            new URL("/api/auth/get-session", frontendUrl),
            {
                headers: { cookie },
                signal: AbortSignal.timeout(5000),
            },
        );

        if (sessionResponse.status === 401) {
            return sendError(res, 401, "Authentication is required.");
        }
        if (!sessionResponse.ok) {
            return sendError(res, 503, "Authentication service is unavailable.");
        }

        const session = await sessionResponse.json();
        if (!session?.user?.id) {
            return sendError(res, 401, "Authentication is required.");
        }

        if (!(await attachStoredUser(req, res, session.user.id))) {
            return;
        }
        return next();
    } catch (error) {
        if (error.name === "TimeoutError" || error.name === "AbortError") {
            return sendError(res, 503, "Authentication service timed out.");
        }
        return sendError(res, 503, "Could not verify the current session.");
    }
}

function requireRole(...roles) {
    return (req, res, next) => {
        if (!roles.includes(req.user.role)) {
            return sendError(res, 403, "You do not have permission to do this.");
        }
        next();
    };
}

function requireItemFields(body) {
    const name = body.itemName ?? body.name;
    const price = Number(body.price);
    const imageUrls = getImageUrls(body);

    if (
        typeof name !== "string" ||
        !name.trim() ||
        !Number.isFinite(price) ||
        price <= 0 ||
        typeof body.category !== "string" ||
        !body.category.trim() ||
        typeof body.location !== "string" ||
        !body.location.trim() ||
        typeof body.description !== "string" ||
        !body.description.trim() ||
        !imageUrls
    ) {
        return null;
    }

    return {
        name: name.trim(),
        category: body.category.trim(),
        price,
        location: body.location.trim(),
        description: body.description.trim(),
        images: imageUrls,
    };
}

app.get("/", (_req, res) => {
    res.json({ message: "PizzaHub API is running." });
});

app.get("/health", (_req, res) => {
    res.json({ status: "ok" });
});

app.get("/api/menu", async (req, res, next) => {
    try {
        const query = { status: "approved" };
        const { search, category, location, sort } = req.query;

        if (typeof search === "string" && search.trim()) {
            const pattern = new RegExp(escapeRegex(search.trim()), "i");
            query.$or = [{ name: pattern }, { description: pattern }];
        }
        if (typeof category === "string" && category.trim()) {
            query.category = category.trim();
        }
        if (typeof location === "string" && location.trim()) {
            query.location = new RegExp(escapeRegex(location.trim()), "i");
        }

        const sortOrder =
            sort === "price-asc"
                ? { price: 1 }
                : sort === "price-desc"
                    ? { price: -1 }
                    : { isFeatured: -1, createdAt: -1 };
        const items = await getDatabase()
            .collection("menu")
            .find(query)
            .sort(sortOrder)
            .limit(100)
            .toArray();

        res.json({ items: items.map(serialize) });
    } catch (error) {
        next(error);
    }
});

app.get(
    "/api/vendor/menu",
    authenticate,
    requireRole("vendor"),
    async (req, res, next) => {
        try {
            const items = await getDatabase()
                .collection("menu")
                .find({ ownerId: req.user.id })
                .sort({ createdAt: -1 })
                .limit(100)
                .toArray();
            res.json({ items: items.map(serialize) });
        } catch (error) {
            next(error);
        }
    },
);

app.get(
    "/api/admin/menu",
    authenticate,
    requireRole("admin"),
    async (req, res, next) => {
        try {
            const { status, search } = req.query;
            const query = {};
            if (typeof status === "string" && status) {
                if (!["pending", "approved", "rejected", "inactive"].includes(status)) {
                    return sendError(res, 400, "Invalid menu status filter.");
                }
                query.status = status;
            }
            if (typeof search === "string" && search.trim()) {
                const pattern = new RegExp(escapeRegex(search.trim()), "i");
                query.$or = [{ name: pattern }, { vendor: pattern }];
            }

            const items = await getDatabase()
                .collection("menu")
                .find(query)
                .sort({ createdAt: -1 })
                .limit(200)
                .toArray();
            res.json({ items: items.map(serialize) });
        } catch (error) {
            next(error);
        }
    },
);

app.get("/api/menu/:id", async (req, res, next) => {
    try {
        if (!validObjectId(req.params.id)) {
            return sendError(res, 404, "Menu item not found.");
        }

        const item = await getDatabase()
            .collection("menu")
            .findOne({
                _id: new ObjectId(req.params.id),
                status: "approved",
            });
        if (!item) {
            return sendError(res, 404, "Menu item not found.");
        }

        res.json({ item: serialize(item) });
    } catch (error) {
        next(error);
    }
});

app.post(
    "/api/menu",
    authenticate,
    requireRole("vendor"),
    async (req, res, next) => {
        try {
            const fields = requireItemFields(req.body);
            if (!fields) {
                return sendError(
                    res,
                    400,
                    "Provide a name, category, positive price, location, description, and image URL.",
                );
            }

            const database = getDatabase();
            if (!req.user.isPremium) {
                const currentItemCount = await database
                    .collection("menu")
                    .countDocuments({
                        ownerId: req.user.id,
                        status: { $in: ["pending", "approved"] },
                    });
                if (currentItemCount >= getVendorMenuLimit(false)) {
                    return sendError(
                        res,
                        403,
                        "The free plan allows up to 3 active or pending menu items. Upgrade to Premium to add more.",
                    );
                }
            }

            const item = {
                ...fields,
                vendor: req.user.businessName || req.user.name || "PizzaHub vendor",
                vendorImage: req.user.image || "",
                ownerId: req.user.id,
                rating: 0,
                status: "pending",
                isPremium: req.user.isPremium,
                isFeatured: req.user.isPremium,
                createdAt: new Date(),
                updatedAt: new Date(),
            };
            const result = await database.collection("menu").insertOne(item);
            res.status(201).json({
                item: serialize({ ...item, _id: result.insertedId }),
            });
        } catch (error) {
            next(error);
        }
    },
);

app.patch(
    "/api/menu/:id",
    authenticate,
    async (req, res, next) => {
        try {
            if (!validObjectId(req.params.id)) {
                return sendError(res, 404, "Menu item not found.");
            }

            const collection = getDatabase().collection("menu");
            const item = await collection.findOne({
                _id: new ObjectId(req.params.id),
            });
            if (!item) {
                return sendError(res, 404, "Menu item not found.");
            }
            if (req.user.role !== "admin" && item.ownerId !== req.user.id) {
                return sendError(res, 403, "You do not own this menu item.");
            }
            if (req.user.role !== "admin" && req.user.role !== "vendor") {
                return sendError(res, 403, "You do not have permission to do this.");
            }

            const changes = {};
            const name = req.body.itemName ?? req.body.name;
            if (name !== undefined) {
                if (typeof name !== "string" || !name.trim()) {
                    return sendError(res, 400, "Menu item name cannot be empty.");
                }
                changes.name = name.trim();
            }
            for (const field of ["category", "location", "description"]) {
                if (req.body[field] !== undefined) {
                    if (
                        typeof req.body[field] !== "string" ||
                        !req.body[field].trim()
                    ) {
                        return sendError(res, 400, `${field} cannot be empty.`);
                    }
                    changes[field] = req.body[field].trim();
                }
            }
            if (req.body.price !== undefined) {
                const price = Number(req.body.price);
                if (!Number.isFinite(price) || price <= 0) {
                    return sendError(res, 400, "Price must be greater than zero.");
                }
                changes.price = price;
            }
            if (
                req.body.image !== undefined ||
                req.body.imageUrl !== undefined ||
                req.body.images !== undefined
            ) {
                const images = getImageUrls(req.body);
                if (!images) {
                    return sendError(res, 400, "Provide valid image URLs.");
                }
                changes.images = images;
            }
            if (req.body.status !== undefined) {
                const allowedStatuses =
                    req.user.role === "admin"
                        ? ["pending", "approved", "rejected", "inactive"]
                        : ["approved", "inactive"];
                if (!allowedStatuses.includes(req.body.status)) {
                    return sendError(res, 400, "Invalid menu item status.");
                }
                if (
                    req.user.role === "vendor" &&
                    !["approved", "inactive"].includes(item.status)
                ) {
                    return sendError(
                        res,
                        403,
                        "Vendors cannot approve items awaiting admin review.",
                    );
                }
                if (
                    req.user.role === "vendor" &&
                    req.body.status === "approved" &&
                    item.status === "inactive" &&
                    !req.user.isPremium
                ) {
                    const activeItems = await collection.countDocuments({
                        ownerId: req.user.id,
                        status: { $in: ["pending", "approved"] },
                    });
                    if (activeItems >= getVendorMenuLimit(false)) {
                        return sendError(
                            res,
                            403,
                            "The free plan allows up to 3 active or pending menu items. Upgrade to Premium to reactivate this item.",
                        );
                    }
                }
                changes.status = req.body.status;
            }
            if (Object.keys(changes).length === 0) {
                return sendError(res, 400, "No supported menu item changes provided.");
            }

            changes.updatedAt = new Date();
            await collection.updateOne(
                { _id: item._id },
                { $set: changes },
            );
            res.json({
                item: serialize({ ...item, ...changes }),
            });
        } catch (error) {
            next(error);
        }
    },
);

app.delete(
    "/api/menu/:id",
    authenticate,
    async (req, res, next) => {
        try {
            if (!validObjectId(req.params.id)) {
                return sendError(res, 404, "Menu item not found.");
            }

            const collection = getDatabase().collection("menu");
            const item = await collection.findOne({
                _id: new ObjectId(req.params.id),
            });
            if (!item) {
                return sendError(res, 404, "Menu item not found.");
            }
            if (req.user.role !== "admin" && item.ownerId !== req.user.id) {
                return sendError(res, 403, "You do not own this menu item.");
            }
            if (req.user.role !== "admin" && req.user.role !== "vendor") {
                return sendError(res, 403, "You do not have permission to do this.");
            }

            await collection.deleteOne({ _id: item._id });
            res.json({ message: "Menu item deleted." });
        } catch (error) {
            next(error);
        }
    },
);

app.get("/api/orders", authenticate, async (req, res, next) => {
    try {
        const filter = getOrdersFilter(req.user);
        if (!filter) {
            return sendError(res, 403, "You do not have permission to view orders.");
        }

        const orders = await getDatabase()
            .collection("orders")
            .find(filter)
            .sort({ createdAt: -1 })
            .limit(100)
            .toArray();
        res.json({ orders: orders.map(serializeOrder) });
    } catch (error) {
        next(error);
    }
});

app.post("/api/orders", authenticate, requireRole("customer"), async (req, res, next) => {
    try {
        const itemId = req.body.itemId || req.body.menuId;
        const { deliveryDate, deliveryAddress, message = "" } = req.body;

        if (
            !validObjectId(itemId) ||
            typeof deliveryDate !== "string" ||
            !/^\d{4}-\d{2}-\d{2}$/.test(deliveryDate) ||
            Number.isNaN(Date.parse(`${deliveryDate}T00:00:00Z`)) ||
            typeof deliveryAddress !== "string" ||
            !deliveryAddress.trim() ||
            typeof message !== "string"
        ) {
            return sendError(
                res,
                400,
                "Provide an itemId, delivery date, delivery address, and valid message.",
            );
        }

        const database = getDatabase();
        const item = await database.collection("menu").findOne({
            _id: new ObjectId(itemId),
            status: "approved",
        });
        if (!item) {
            return sendError(res, 404, "Menu item not found or unavailable.");
        }

        const order = {
            customerId: req.user.id,
            customerName: req.user.name || "",
            customerEmail: req.user.email || "",
            vendorId: item.ownerId,
            item: {
                id: item._id.toString(),
                name: item.name,
                price: item.price,
                image: item.images[0],
                vendor: item.vendor,
            },
            deliveryDate,
            deliveryAddress: deliveryAddress.trim(),
            message: message.trim(),
            status: "pending",
            createdAt: new Date(),
            updatedAt: new Date(),
        };
        const result = await database.collection("orders").insertOne(order);
        res.status(201).json({
            order: { ...order, id: result.insertedId.toString() },
        });
    } catch (error) {
        next(error);
    }
});

app.patch(
    "/api/orders/:id",
    authenticate,
    requireRole("vendor", "admin"),
    async (req, res, next) => {
        try {
            if (!validObjectId(req.params.id)) {
                return sendError(res, 404, "Order not found.");
            }
            if (!["accepted", "rejected"].includes(req.body.status)) {
                return sendError(res, 400, "Order status must be accepted or rejected.");
            }

            const collection = getDatabase().collection("orders");
            const order = await collection.findOne({
                _id: new ObjectId(req.params.id),
            });
            if (!order) {
                return sendError(res, 404, "Order not found.");
            }
            if (req.user.role === "vendor" && order.vendorId !== req.user.id) {
                return sendError(res, 403, "You do not own this order.");
            }
            if (order.status !== "pending") {
                return sendError(res, 409, "Only pending orders can be updated.");
            }

            const updatedAt = new Date();
            const ownershipFilter =
                req.user.role === "vendor" ? { vendorId: req.user.id } : {};
            const result = await collection.updateOne(
                {
                    _id: order._id,
                    status: "pending",
                    ...ownershipFilter,
                },
                { $set: { status: req.body.status, updatedAt } },
            );
            if (result.matchedCount === 0) {
                return sendError(res, 409, "This order has already been updated.");
            }

            res.json({
                order: serializeOrder({
                    ...order,
                    status: req.body.status,
                    updatedAt,
                }),
            });
        } catch (error) {
            next(error);
        }
    },
);

app.patch(
    "/api/orders/:id/cancel",
    authenticate,
    requireRole("customer"),
    async (req, res, next) => {
        try {
            if (!validObjectId(req.params.id)) {
                return sendError(res, 404, "Order not found.");
            }

            const collection = getDatabase().collection("orders");
            const order = await collection.findOne({
                _id: new ObjectId(req.params.id),
            });
            if (!order) {
                return sendError(res, 404, "Order not found.");
            }
            if (order.customerId !== req.user.id) {
                return sendError(res, 403, "You do not own this order.");
            }
            if (order.status !== "pending") {
                return sendError(res, 409, "Only pending orders can be cancelled.");
            }

            await collection.updateOne(
                { _id: order._id, status: "pending" },
                { $set: { status: "cancelled", updatedAt: new Date() } },
            );
            res.json({ message: "Order cancelled." });
        } catch (error) {
            next(error);
        }
    },
);

app.get("/api/profile", authenticate, async (req, res, next) => {
    try {
        const user = await getDatabase()
            .collection("user")
            .findOne(getUserIdFilter(req.user.id));
        if (!user) {
            return sendError(res, 404, "User profile not found.");
        }
        res.json({ user: serializeUser(user) });
    } catch (error) {
        next(error);
    }
});

app.patch("/api/profile", authenticate, async (req, res, next) => {
    try {
        const changes = {};

        if (req.body.name !== undefined) {
            if (typeof req.body.name !== "string" || !req.body.name.trim()) {
                return sendError(res, 400, "Name cannot be empty.");
            }
            changes.name = req.body.name.trim();
        }
        if (req.body.image !== undefined) {
            if (typeof req.body.image !== "string") {
                return sendError(res, 400, "Image must be a URL.");
            }
            if (req.body.image) {
                try {
                    const image = new URL(req.body.image);
                    if (image.protocol !== "http:" && image.protocol !== "https:") {
                        return sendError(res, 400, "Image must be an HTTP(S) URL.");
                    }
                } catch {
                    return sendError(res, 400, "Image must be a valid URL.");
                }
            }
            changes.image = req.body.image;
        }
        if (req.body.businessName !== undefined) {
            if (
                req.user.role !== "vendor" ||
                typeof req.body.businessName !== "string" ||
                !req.body.businessName.trim()
            ) {
                return sendError(res, 400, "A valid vendor business name is required.");
            }
            changes.businessName = req.body.businessName.trim();
        }
        if (Object.keys(changes).length === 0) {
            return sendError(res, 400, "No supported profile changes provided.");
        }

        const result = await getDatabase()
            .collection("user")
            .updateOne(getUserIdFilter(req.user.id), { $set: changes });
        if (result.matchedCount === 0) {
            return sendError(res, 404, "User profile not found.");
        }
        res.json({ message: "Profile updated.", user: { ...req.user, ...changes } });
    } catch (error) {
        next(error);
    }
});

app.get(
    "/api/vendor/stats",
    authenticate,
    requireRole("vendor"),
    async (req, res, next) => {
        try {
            const database = getDatabase();
            const [totalItems, pendingItems, activeItems, pendingOrders, acceptedOrders] =
                await Promise.all([
                    database.collection("menu").countDocuments({ ownerId: req.user.id }),
                    database.collection("menu").countDocuments({
                        ownerId: req.user.id,
                        status: "pending",
                    }),
                    database.collection("menu").countDocuments({
                        ownerId: req.user.id,
                        status: "approved",
                    }),
                    database.collection("orders").countDocuments({
                        vendorId: req.user.id,
                        status: "pending",
                    }),
                    database.collection("orders").countDocuments({
                        vendorId: req.user.id,
                        status: "accepted",
                    }),
                ]);

            res.json({
                menuItems: { total: totalItems, pending: pendingItems, active: activeItems },
                orders: { pending: pendingOrders, accepted: acceptedOrders },
                isPremium: req.user.isPremium,
                subscriptionStatus: req.user.subscriptionStatus,
            });
        } catch (error) {
            next(error);
        }
    },
);

app.get(
    "/api/admin/users",
    authenticate,
    requireRole("admin"),
    async (req, res, next) => {
        try {
            const { search, role } = req.query;
            const query = {};
            if (typeof role === "string" && role) {
                if (!["customer", "vendor", "admin"].includes(role)) {
                    return sendError(res, 400, "Invalid role filter.");
                }
                query.role = role;
            }
            if (typeof search === "string" && search.trim()) {
                const pattern = new RegExp(escapeRegex(search.trim()), "i");
                query.$or = [{ name: pattern }, { email: pattern }, { businessName: pattern }];
            }

            const users = await getDatabase()
                .collection("user")
                .find(query)
                .sort({ createdAt: -1 })
                .limit(200)
                .toArray();
            res.json({ users: users.map(serializeUser) });
        } catch (error) {
            next(error);
        }
    },
);

app.patch(
    "/api/admin/users/:id",
    authenticate,
    requireRole("admin"),
    async (req, res, next) => {
        try {
            if (typeof req.body.blocked !== "boolean") {
                return sendError(res, 400, "The blocked field must be a boolean.");
            }

            const collection = getDatabase().collection("user");
            const filter = getUserIdFilter(req.params.id);
            const user = await collection.findOne(filter);
            if (!user) {
                return sendError(res, 404, "User not found.");
            }
            if (
                req.body.blocked &&
                String(user._id ?? user.id) === req.user.id
            ) {
                return sendError(res, 400, "You cannot block your own admin account.");
            }

            await collection.updateOne(filter, {
                $set: { blocked: req.body.blocked, updatedAt: new Date() },
            });
            res.json({
                message: req.body.blocked ? "User blocked." : "User unblocked.",
                user: serializeUser({ ...user, blocked: req.body.blocked }),
            });
        } catch (error) {
            next(error);
        }
    },
);

app.get(
    "/api/admin/transactions",
    authenticate,
    requireRole("admin"),
    async (req, res, next) => {
        try {
            const transactions = await getDatabase()
                .collection("transactions")
                .find({})
                .sort({ createdAt: -1 })
                .limit(200)
                .toArray();
            res.json({
                transactions: transactions.map(({ _id, ...transaction }) => ({
                    ...transaction,
                    id: _id.toString(),
                })),
            });
        } catch (error) {
            next(error);
        }
    },
);

app.get(
    "/api/admin/stats",
    authenticate,
    requireRole("admin"),
    async (_req, res, next) => {
        try {
            const database = getDatabase();
            const [users, vendors, customers, menuItems, pendingMenuItems, orders, transactions, paidTotals] =
                await Promise.all([
                    database.collection("user").countDocuments({}),
                    database.collection("user").countDocuments({ role: "vendor" }),
                    database.collection("user").countDocuments({ role: "customer" }),
                    database.collection("menu").countDocuments({}),
                    database.collection("menu").countDocuments({ status: "pending" }),
                    database.collection("orders").countDocuments({}),
                    database.collection("transactions").countDocuments({}),
                    database.collection("transactions")
                        .aggregate([
                            { $match: { status: "paid" } },
                            { $group: { _id: null, amount: { $sum: "$amount" } } },
                        ])
                        .toArray(),
                ]);

            res.json({
                users: { total: users, vendors, customers },
                menuItems: { total: menuItems, pending: pendingMenuItems },
                orders,
                transactions,
                paidAmount: paidTotals[0]?.amount || 0,
            });
        } catch (error) {
            next(error);
        }
    },
);

app.post(
    "/api/subscription/checkout",
    authenticate,
    requireRole("vendor"),
    async (req, res) => {
        if (req.user.isPremium) {
            return sendError(res, 409, "Your vendor account already has Premium.");
        }

        const stripeKey = process.env.STRIPE_SECRET_KEY;
        const priceId = process.env.STRIPE_PRICE_ID;

        if (!stripeKey || !priceId) {
            return sendError(
                res,
                503,
                "Stripe checkout is not configured on the server.",
            );
        }

        const successUrl =
            process.env.STRIPE_SUCCESS_URL ||
            `${frontendUrl}/success?session_id={CHECKOUT_SESSION_ID}`;
        const cancelUrl =
            process.env.STRIPE_CANCEL_URL || `${frontendUrl}/payment-cancel`;

        try {
            const stripeClient = new Stripe(stripeKey);
            const price = await stripeClient.prices.retrieve(priceId);
            if (
                !price.active ||
                !price.recurring ||
                price.recurring.interval !== "month"
            ) {
                return sendError(
                    res,
                    400,
                    "STRIPE_PRICE_ID must refer to an active monthly recurring Stripe price.",
                );
            }

            const checkoutParams = {
                mode: "subscription",
                line_items: [{ price: priceId, quantity: 1 }],
                client_reference_id: req.user.id,
                subscription_data: { metadata: { userId: req.user.id } },
                success_url: successUrl,
                cancel_url: cancelUrl,
            };
            if (req.user.stripeCustomerId) {
                checkoutParams.customer = req.user.stripeCustomerId;
            } else if (req.user.email) {
                checkoutParams.customer_email = req.user.email;
            }

            const checkout =
                await stripeClient.checkout.sessions.create(checkoutParams);
            if (!checkout.url || !checkout.id) {
                return sendError(res, 502, "Stripe returned an invalid checkout session.");
            }

            res.status(201).json({ id: checkout.id, url: checkout.url });
        } catch (error) {
            console.error("Stripe Checkout request failed:", error.message);
            const message = error.type?.startsWith("Stripe")
                ? error.message
                : "Could not reach Stripe Checkout.";
            sendError(res, 502, message);
        }
    },
);

app.post(
    "/api/subscription/portal",
    authenticate,
    requireRole("vendor"),
    async (req, res) => {
        const stripeKey = process.env.STRIPE_SECRET_KEY;
        if (!stripeKey) {
            return sendError(res, 503, "Stripe billing portal is not configured.");
        }
        if (!req.user.stripeCustomerId) {
            return sendError(
                res,
                409,
                "A verified Premium subscription is required to manage billing.",
            );
        }

        try {
            const params = new URLSearchParams({
                customer: req.user.stripeCustomerId,
                return_url:
                    process.env.STRIPE_PORTAL_RETURN_URL ||
                    `${frontendUrl}/dashboard/vendor/subscription`,
            });
            const stripeResponse = await fetch(
                "https://api.stripe.com/v1/billing_portal/sessions",
                {
                    method: "POST",
                    headers: {
                        Authorization: `Bearer ${stripeKey}`,
                        "Content-Type": "application/x-www-form-urlencoded",
                    },
                    body: params,
                    signal: AbortSignal.timeout(10000),
                },
            );
            const portal = await stripeResponse.json();
            if (!stripeResponse.ok || !portal.url) {
                console.error("Stripe billing portal request failed:", portal.error?.message);
                return sendError(res, 502, "Stripe could not open billing management.");
            }

            res.json({ url: portal.url });
        } catch (error) {
            console.error("Stripe billing portal request failed:", error.message);
            sendError(res, 502, "Could not reach Stripe billing management.");
        }
    },
);

async function updateVendorSubscription(userId, subscription) {
    const userCollection = getDatabase().collection("user");
    const user = await userCollection.findOne(getUserIdFilter(userId));
    if (!user) {
        throw new Error("Stripe subscription belongs to an unknown user.");
    }

    const subscriptionId =
        typeof subscription.id === "string"
            ? subscription.id
            : subscription.id?.id;
    const isPremium = ["active", "trialing"].includes(subscription.status);
    const storedUserId = String(user._id ?? user.id ?? userId);
    const updates = {
        isPremium,
        subscriptionStatus: subscription.status,
        premiumSubscriptionId:
            subscriptionId || user.premiumSubscriptionId || null,
        updatedAt: new Date(),
    };
    if (subscription.customer) {
        updates.stripeCustomerId =
            typeof subscription.customer === "string"
                ? subscription.customer
                : subscription.customer.id;
    }

    await userCollection.updateOne(getUserIdFilter(storedUserId), { $set: updates });
    await getDatabase()
        .collection("menu")
        .updateMany(
            { ownerId: storedUserId },
            { $set: { isPremium, isFeatured: isPremium, updatedAt: new Date() } },
        );
}

export function isStripeCheckoutPending(checkout, subscriptionStatus) {
    const paymentConfirmed = ["paid", "no_payment_required"].includes(
        checkout?.payment_status,
    );
    return (
        checkout?.mode === "subscription" &&
        checkout?.status === "complete" &&
        (!paymentConfirmed || subscriptionStatus === "incomplete")
    );
}

app.post("/api/subscription/webhook", async (req, res, next) => {
    const webhookSecret = process.env.STRIPE_WEBHOOK_SECRET;
    if (!webhookSecret) {
        return sendError(res, 503, "Stripe webhook is not configured.");
    }

    const signature = req.get("stripe-signature");
    if (!verifyStripeSignature(req.body, signature, webhookSecret)) {
        return sendError(res, 400, "Invalid Stripe webhook signature.");
    }

    let event;
    try {
        event = JSON.parse(req.body.toString("utf8"));
    } catch {
        return sendError(res, 400, "Stripe webhook body is invalid JSON.");
    }

    try {
        const object = event.data?.object;
        if (event.type === "checkout.session.completed" && object?.mode === "subscription") {
            const userId = object.client_reference_id || object.metadata?.userId;
            if (userId) {
                const paid = ["paid", "no_payment_required"].includes(object.payment_status);
                await updateVendorSubscription(userId, {
                    id: object.subscription,
                    customer: object.customer,
                    status: paid ? "active" : "incomplete",
                });
            }
        } else if (
            ["customer.subscription.updated", "customer.subscription.deleted"].includes(
                event.type,
            )
        ) {
            const subscription = object;
            const userId = subscription?.metadata?.userId;
            if (userId) {
                await updateVendorSubscription(userId, {
                    ...subscription,
                    status:
                        event.type === "customer.subscription.deleted"
                            ? "canceled"
                            : subscription.status,
                });
            }
        } else if (
            event.type === "invoice.paid" ||
            event.type === "invoice.payment_failed"
        ) {
            const invoice = object;
            const subscriptionId =
                invoice?.subscription ||
                invoice?.parent?.subscription_details?.subscription;
            const normalizedSubscriptionId =
                typeof subscriptionId === "string"
                    ? subscriptionId
                    : subscriptionId?.id;
            const customerId =
                typeof invoice?.customer === "string"
                    ? invoice.customer
                    : invoice?.customer?.id;
            const userFilters = [
                ...(customerId ? [{ stripeCustomerId: customerId }] : []),
                ...(normalizedSubscriptionId
                    ? [{ premiumSubscriptionId: normalizedSubscriptionId }]
                    : []),
            ];
            const userId =
                invoice?.parent?.subscription_details?.metadata?.userId ||
                invoice?.subscription_details?.metadata?.userId;
            const userCollection = getDatabase().collection("user");
            const user = userId
                ? await userCollection.findOne(getUserIdFilter(userId))
                : userFilters.length
                    ? await userCollection.findOne({ $or: userFilters })
                    : null;

            if (user) {
                await getDatabase()
                    .collection("transactions")
                    .updateOne(
                        { stripeEventId: event.id },
                        {
                            $setOnInsert: {
                                stripeEventId: event.id,
                                vendorId: String(user._id ?? user.id),
                                vendorName: user.businessName || user.name || "",
                                invoiceId: invoice.id,
                                subscriptionId: normalizedSubscriptionId,
                                amount: invoice.amount_paid ?? invoice.amount_due ?? 0,
                                currency: invoice.currency || "usd",
                                status:
                                    event.type === "invoice.paid" ? "paid" : "failed",
                                createdAt: new Date((event.created || Date.now() / 1000) * 1000),
                            },
                        },
                        { upsert: true },
                    );
            }
        }

        res.json({ received: true });
    } catch (error) {
        next(error);
    }
});

app.use((error, _req, res, _next) => {
    console.error("API request failed:", error);
    if (error instanceof SyntaxError && "body" in error) {
        return sendError(res, 400, "Request body must be valid JSON.");
    }
    res.status(500).json({ message: "An unexpected server error occurred." });
});

export async function connectToMongoDB() {
    if (db) {
        return db;
    }

    const uri = process.env.MONGODB_URI || process.env.DATABASE_URI;
    if (!uri) {
        throw new Error("Set MONGODB_URI or DATABASE_URI before starting the API.");
    }

    client = new MongoClient(uri);
    await client.connect();
    db = client.db(databaseName);
    await db.command({ ping: 1 });
    console.log(`Connected to MongoDB database "${databaseName}".`);
    return db;
}

export async function startServer(listenPort = port) {
    await connectToMongoDB();
    return app.listen(listenPort, () => {
        console.log(`PizzaHub API listening on port ${listenPort}.`);
    });
}

export { app };

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
    startServer().catch((error) => {
        console.error("Could not start PizzaHub API:", error.message);
        process.exitCode = 1;
    });
}
// Payments Related APIs

app.post(
    "/payments/checkout-verify",
    authenticate,
    requireRole("vendor"),
    async (req, res, next) => {
        const { sessionId } = req.body || {};
        if (typeof sessionId !== "string" || !sessionId.trim()) {
            return sendError(res, 400, "A valid Stripe Checkout session ID is required.");
        }

        const stripeKey = process.env.STRIPE_SECRET_KEY;
        if (!stripeKey) {
            return sendError(res, 503, "Stripe is not configured on the server.");
        }

        try {
            const stripeClient = new Stripe(stripeKey);
            const checkout =
                await stripeClient.checkout.sessions.retrieve(sessionId);
            const checkoutUserId =
                checkout.client_reference_id || checkout.metadata?.userId;
            if (checkoutUserId !== req.user.id) {
                return sendError(res, 403, "This checkout session belongs to another account.");
            }
            if (checkout.mode !== "subscription" || checkout.status !== "complete") {
                return sendError(res, 409, "Stripe has not confirmed this subscription payment.");
            }
            if (isStripeCheckoutPending(checkout)) {
                return res.status(202).json({
                    success: false,
                    pending: true,
                    message: "Stripe is still processing this payment.",
                });
            }

            const subscriptionId =
                typeof checkout.subscription === "string"
                    ? checkout.subscription
                    : checkout.subscription?.id;
            if (!subscriptionId) {
                return sendError(res, 409, "The completed checkout has no subscription.");
            }

            const subscription =
                await stripeClient.subscriptions.retrieve(subscriptionId);
            if (isStripeCheckoutPending(checkout, subscription.status)) {
                return res.status(202).json({
                    success: false,
                    pending: true,
                    message: "Stripe is still activating this subscription.",
                });
            }
            if (!["active", "trialing"].includes(subscription.status)) {
                return sendError(res, 409, "The Stripe subscription is not active.");
            }

            await updateVendorSubscription(req.user.id, subscription);
            return res.json({
                success: true,
                subscriptionStatus: subscription.status,
            });
        } catch (error) {
            if (error.type?.startsWith("Stripe")) {
                console.error("Stripe Checkout verification failed:", error.message);
                return sendError(res, 502, error.message);
            }
            return next(error);
        }
    },
);
export default app;