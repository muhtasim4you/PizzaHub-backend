import "dotenv/config";
import cors from "cors";
import express from "express";
import { createRemoteJWKSet, jwtVerify } from "jose";
import { MongoClient, ObjectId } from "mongodb";
import { fileURLToPath } from "node:url";
import path from "node:path";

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

async function authenticate(req, res, next) {
    const authorization = req.get("authorization");

    if (authorization?.startsWith("Bearer ")) {
        try {
            const jwksUrl = new URL(
                process.env.BETTER_AUTH_JWKS_URL || "/api/auth/jwks",
                frontendUrl,
            );
            jwks ??= createRemoteJWKSet(jwksUrl);
            const { payload } = await jwtVerify(
                authorization.slice("Bearer ".length),
                jwks,
            );
            const tokenUser =
                payload.user && typeof payload.user === "object"
                    ? payload.user
                    : {};
            const id =
                payload.sub || payload.userId || tokenUser.id || payload.id;

            if (!id) {
                return sendError(res, 401, "Invalid authentication token.");
            }

            req.user = {
                id: String(id),
                role: payload.role || tokenUser.role || "customer",
                email: payload.email || tokenUser.email,
                name: payload.name || tokenUser.name,
                image: payload.image || tokenUser.image,
                businessName:
                    payload.businessName || tokenUser.businessName,
            };
            return next();
        } catch {
            return sendError(res, 401, "Invalid or expired authentication token.");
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

        req.user = {
            id: String(session.user.id),
            role: session.user.role || "customer",
            email: session.user.email,
            name: session.user.name,
            image: session.user.image,
            businessName: session.user.businessName,
        };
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
                  : { createdAt: -1 };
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

            const item = {
                ...fields,
                vendor: req.user.businessName || req.user.name || "PizzaHub vendor",
                vendorImage: req.user.image || "",
                ownerId: req.user.id,
                rating: 0,
                status: "pending",
                isPremium: false,
                createdAt: new Date(),
                updatedAt: new Date(),
            };
            const result = await getDatabase().collection("menu").insertOne(item);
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

app.post(
    "/api/subscription/checkout",
    authenticate,
    requireRole("vendor"),
    async (req, res) => {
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
            `${frontendUrl}/payment-success?session_id={CHECKOUT_SESSION_ID}`;
        const cancelUrl =
            process.env.STRIPE_CANCEL_URL || `${frontendUrl}/payment-cancel`;
        const params = new URLSearchParams({
            mode: "subscription",
            "line_items[0][price]": priceId,
            "line_items[0][quantity]": "1",
            "client_reference_id": req.user.id,
            "customer_email": req.user.email || "",
            success_url: successUrl,
            cancel_url: cancelUrl,
        });

        try {
            const stripeResponse = await fetch(
                "https://api.stripe.com/v1/checkout/sessions",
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
            const checkout = await stripeResponse.json();
            if (!stripeResponse.ok) {
                console.error("Stripe Checkout request failed:", checkout.error?.message);
                return sendError(
                    res,
                    502,
                    "Stripe could not create a checkout session.",
                );
            }
            if (!checkout.url || !checkout.id) {
                return sendError(res, 502, "Stripe returned an invalid checkout session.");
            }

            res.status(201).json({ id: checkout.id, url: checkout.url });
        } catch (error) {
            console.error("Stripe Checkout request failed:", error.message);
            sendError(res, 502, "Could not reach Stripe Checkout.");
        }
    },
);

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
