const winston = require("winston");

// Initialize Winston

const logger = winston.createLogger({
  level: "info",
  format: winston.format.json(),
  transports: [
    // Write logs to a file
    new winston.transports.File({ filename: "error.log", level: "error" }),
    // Write logs to the console
    new winston.transports.Console({
      format: winston.format.simple(),
    }),
  ],
});
exports.logger = logger;
