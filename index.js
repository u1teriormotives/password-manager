/**
 * Copyright 2025 u1terior
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *   http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

import {
  createCipheriv,
  createDecipheriv,
  createHash,
  randomBytes,
  randomInt,
  scryptSync,
} from "node:crypto";
import { existsSync } from "node:fs";
import { appendFile, mkdir, readFile, writeFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import { createInterface } from "node:readline/promises";
import { fileURLToPath } from "node:url";

import "dotenv/config";

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);
const rl = createInterface({ input: process.stdin, output: process.stdout });

process.once("SIGINT", () => rl.close());
process.once("exit", () => rl.close());

if (!existsSync(join(__dirname, ".data"))) {
  console.log(
    ".data directory does not exist under the working directory! Attempting to make it now."
  );
  try {
    await mkdir(join(__dirname, ".data"), null);
    console.log("Made .data!");
  } catch (error) {
    throw error;
  }
}
if (!existsSync(join(__dirname, ".data", ".storage.json"))) {
  console.log("Storage file doesn't exist! Attempting to make it now.");
  try {
    await writeFile(join(__dirname, ".data", ".storage.json"), "{}", "utf8");
    console.log("Made storage file!");
  } catch (error) {
    throw error;
  }
}
if (!existsSync(join(__dirname, ".env"))) {
  console.log("Environment file doesn't exist!! Attempting to initalize it!");
  try {
    await writeFile(join(__dirname, ".env"), "", "utf8");
    console.log("Initalized it!");
  } catch (error) {
    throw error;
  }
}

if (!process.env.HASHED_PASSWORD) {
  console.log("You don't have a password to access the system yet!");

  const password = await rl.question("Enter a password: ");
  if (!password || password.trim() === "") {
    console.log("You must enter a password!");
    process.exit(1);
  }
  const hash = createHash("sha512", { encoding: "utf8" })
    .update(password.trim())
    .digest("base64");

  try {
    await appendFile(join(__dirname, ".env"), `HASHED_PASSWORD="${hash}"\n`);
    console.log("Saved password. Please re-run the program.");
    process.exit(0);
  } catch (error) {
    throw error;
  }
}

const makePassword = async (data, main) => {
  if (!(data instanceof Object)) {
    rl.close();
    throw new TypeError("data isn't an object!");
  } else if (!(main instanceof Object)) {
    rl.close();
    throw new TypeError("main isn't an object!");
  } else if (data.passwords && !Array.isArray(data.passwords)) {
    rl.close();
    throw new TypeError("data.passwords isn't an array!");
  } else if (!main.username || !main.website || !main.password) {
    rl.close();
    throw new TypeError("main doesn't have the correct structure!");
  }

  if (!data.passwords) {
    data.passwords = [main];
    return data;
  } else {
    data.passwords.push(main);
    return data;
  }
};
const checkHashPassword = (password) => {
  if (typeof password !== "string") return false;
  const hash = createHash("sha512").update(password).digest("base64");
  if (hash === process.env.HASHED_PASSWORD) return true;
  else return false;
};
const createPassword = (length = 55) => {
  const characters =
    "qwertyuiopasdfghjklzxcvbnmQWERTYUIOPASDFGHJKLZXCVBNM1234567890-=_+[]{}()!~`@#$%^&*|:;<>,./?'\"";
  let str = "";
  for (let i = 0; i < length; i++) {
    str += characters.at(randomInt(characters.length));
  }
  return str;
};
const encrypt = (i, k) => {
  const iv = randomBytes(16);
  const cipher = createCipheriv("aes-256-gcm", k, iv);
  const e = Buffer.concat([cipher.update(i, "utf8"), cipher.final()]);
  const t = cipher.getAuthTag();
  return {
    iv: iv.toString("hex"),
    content: e.toString("hex"),
    tag: t.toString("hex"),
  };
};
const decrypt = (i, k) => {
  const decipher = createDecipheriv("aes-256-gcm", k, Buffer.from(i.iv, "hex"));
  decipher.setAuthTag(Buffer.from(i.tag, "hex"));
  const d = Buffer.concat([
    decipher.update(Buffer.from(i.content, "hex")),
    decipher.final(),
  ]);
  return d.toString("utf8");
};
const key = (p) => scryptSync(p, "jasdfiqoqASIHDFQdxanfsa", 32);

class Data {
  static async read() {
    return JSON.parse(
      await readFile(join(__dirname, ".data", ".storage.json"), "utf8")
    );
  }
  static async update(data) {
    try {
      if (typeof data !== "string")
        throw new TypeError("data is not an object");
      await writeFile(join(__dirname, ".data", ".storage.json"), data, "utf8");
      return true;
    } catch (error) {
      console.error(error);
      return error;
    }
  }
}

const password = (await rl.question("Enter your password: ")).trim();
if (checkHashPassword(password)) console.log("Correct password!");
else {
  console.log("Password incorrect.");
  process.exit(1);
}
let data = await Data.read();

let loop = true;
while (loop) {
  const answer = (await rl.question("Enter command: ")).toLowerCase().trim();
  if (!answer || answer === "") {
    console.log("Enter a command.");
    continue;
  }
  if (answer === "exit" || answer === "e") {
    console.log("Goodbye!");
    rl.close();
    break;
  } else if (
    answer === "clear" ||
    answer === "c" ||
    answer === "cls" ||
    answer === "clr"
  ) {
    console.clear();
    continue;
  }
  const split = answer.split(" ");
  const command = split[0];

  if (command === "gen" || command === "generate") {
    const arg1 = split[1];
    let len = 55;
    if (arg1 && !isNaN(Number(arg1))) {
      len = Number(arg1);
    }

    console.log(createPassword(len));
    continue;
  } else if (command === "s" || command === "set") {
    let [arg1, arg2, arg3] = split.slice(1, 4);
    arg1 = arg1.trim();
    arg2 = arg2.trim();
    arg3 = arg3.trim();
    console.log(arg1, arg2, arg3);
    if (!arg1 || !arg2 || !arg3) {
      console.log(
        "Malformed request; usage: set <url> <username | email> <password>"
      );
      continue;
    }

    const k = key(password);
    const website = arg1;
    const username = encrypt(arg2, k);
    const pass = encrypt(arg3, k);

    const d = await makePassword(data, { website, username, password: pass });

    const worked = await Data.update(JSON.stringify(d, null, 0));
    if (worked) {
      data = Data.read();
      continue;
    } else process.exit(1);
  } else if (
    command === "r" ||
    command === "g" ||
    command === "retrieve" ||
    command === "get"
  ) {
    const arg1 = split[1].trim();
    if (!Array.isArray(data.passwords)) {
      console.error("data.passwords is not an array");
      continue;
    }
    const all = [];
    data.passwords.forEach((i) => {
      if (i.website && i.website === arg1) all.push(i);
    });
    if (all.length === 0) {
      console.log("No passwords saved for that website!");
      continue;
    }
    const de = [];
    const k = key(password);
    for (let i = 0; i < all.length; i++) {
      de.push({
        username: decrypt(all[i].username, k),
        password: decrypt(all[i].password, k),
      });
    }
    de.forEach((i) =>
      console.log(`Username: ${i.username}\nPassword: ${i.password}\n---`)
    );
  }
}
