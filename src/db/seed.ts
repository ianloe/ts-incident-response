import { seedDatabase } from "./seed-lib";

seedDatabase()
  .then(() => {
    console.log("Seed complete.");
  })
  .catch((err) => {
    console.error("Seed failed:", err);
    process.exit(1);
  });
