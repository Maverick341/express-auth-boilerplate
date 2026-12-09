import app from "./app.js";
import connectDB from "./db/db-connect.js";
import { env } from "./config/env.js";

connectDB()
    .then(() => {
        app.listen(env.PORT, () => console.log(`Server is running on port: ${env.PORT}`));
    })
    .catch((err) => {
        console.error("PostgreSQL connection error", err);
        process.exit(1);
    })