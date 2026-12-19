"use strict";

const express = require("express");
const router = express.Router();

router.get("/", (req, res) => {
  res.redirect("/proxy/");
});

router.use("/", require("../controllers/proxy"));

module.exports = router;
