"use strict";

const express = require("express");
const router = express.Router();

router.use("/", require("../controllers/proxy"));

module.exports = router;
