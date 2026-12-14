import express from "express";
import "dotenv/config";
import { MongoClient } from "mongodb";
import { createRemoteJWKSet, jwtVerify } from "jose";


const app = express();
const client = new MongoClient(process.env.MONGODB_URI);
const port = 8000;

app.get("/", (req, res) => {
    res.send("Hello World from PH..");
});

app.listen(port, () => {
    console.log(`Example app listening on port ${port}`);
});

export async function connectToMongoDB() {
    try {
        await client.connect();
        console.log("You successfully connected to MongoDB!");
        return client;
    } catch (err) {
        console.dir(err);
    }
}
const verifyToken = async (req, res, next) => {
    const authHeader = req.headers.authorization;

    if (!authHeader) {
        return res.status(401).send({ msg: "Unauthorized!" });
    }

    const token = authHeader.split(" ")[1];

    if (!token) {
        return res.status(401).send({ msg: "Unauthorized!" });
    }

    const JWKS = createRemoteJWKSet(
        new URL(`${process.env.CLIENT_URL}/api/auth/jwks`),
    );

    try {
        const { payload } = await jwtVerify(token, JWKS);

        next();
    } catch (error) {
        return res.status(500).send({ msg: "Server Error!" });
    }
};

connectToMongoDB();
