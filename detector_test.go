package godentify

import (
	"testing"
)

// helper: assert IsCode and optionally check Language
func assertCode(t *testing.T, name string, content []byte, expectLang string) {
	t.Helper()
	r := Detect(content, 32)
	if !r.IsCode {
		t.Errorf("%s: not detected as code (confidence=%.2f)\nScores: %+v", name, r.Confidence, r.Scores)
		return
	}
	if expectLang != "" && r.Language != expectLang {
		t.Errorf("%s: language=%q, expected=%q (confidence=%.2f)", name, r.Language, expectLang, r.Confidence)
	}
	t.Logf("%s: lang=%s confidence=%.2f", name, r.Language, r.Confidence)
}

func assertNotCode(t *testing.T, name string, content []byte) {
	t.Helper()
	r := Detect(content, 32)
	if r.IsCode {
		t.Errorf("%s: falsely detected as code (lang=%s confidence=%.2f)\nScores: %+v",
			name, r.Language, r.Confidence, r.Scores)
	}
	t.Logf("%s: IsCode=%v confidence=%.2f", name, r.IsCode, r.Confidence)
}

// --- Language identification ---

func TestLang_Go(t *testing.T) {
	assertCode(t, "Go", []byte(`package main

import (
	"fmt"
	"os"
)

func main() {
	args := os.Args[1:]
	if len(args) == 0 {
		fmt.Println("no arguments")
		return
	}
	for i, arg := range args {
		fmt.Printf("arg[%d] = %s\n", i, arg)
	}
}
`), "go")
}

func TestLang_Python(t *testing.T) {
	assertCode(t, "Python", []byte(`import os
import sys
from pathlib import Path

def process_files(directory):
    """Process all files in the given directory."""
    results = []
    for entry in Path(directory).iterdir():
        if entry.is_file():
            with open(entry, 'r') as f:
                content = f.read()
                results.append({
                    'name': entry.name,
                    'size': len(content),
                })
    return results

if __name__ == '__main__':
    print("done")
`), "python")
}

func TestLang_PythonShebang(t *testing.T) {
	assertCode(t, "Python+shebang", []byte(`#!/usr/bin/env python3
import sys

def main():
    for line in sys.stdin:
        print(line.strip().upper())

main()
`), "python")
}

func TestLang_Rust(t *testing.T) {
	assertCode(t, "Rust", []byte(`use std::collections::HashMap;
use std::io::{self, Read};

fn count_words(text: &str) -> HashMap<&str, usize> {
    let mut counts = HashMap::new();
    for word in text.split_whitespace() {
        let entry = counts.entry(word).or_insert(0);
        *entry += 1;
    }
    counts
}

fn main() -> io::Result<()> {
    let mut input = String::new();
    io::stdin().read_to_string(&mut input)?;
    let counts = count_words(&input);
    for (word, count) in &counts {
        println!("{}: {}", word, count);
    }
    Ok(())
}
`), "rust")
}

func TestLang_JavaScript(t *testing.T) {
	assertCode(t, "JavaScript", []byte(`const express = require('express');
const app = express();

app.use(express.json());
const users = new Map();

app.get('/api/users/:id', (req, res) => {
    const user = users.get(req.params.id);
    if (!user) {
        return res.status(404).json({ error: 'not found' });
    }
    res.json(user);
});

app.listen(3000, () => console.log('listening on :3000'));
`), "javascript")
}

func TestLang_TypeScript(t *testing.T) {
	assertCode(t, "TypeScript", []byte(`interface User {
    id: string;
    name: string;
    email: string;
    active: boolean;
}

const users: Map<string, User> = new Map();

async function getUser(id: string): Promise<User | null> {
    const user = users.get(id);
    if (!user) {
        return null;
    }
    return user;
}

export async function createUser(name: string, email: string): Promise<User> {
    const id = crypto.randomUUID();
    const user: User = { id, name, email, active: true };
    users.set(id, user);
    return user;
}
`), "typescript")
}

func TestLang_Cpp(t *testing.T) {
	assertCode(t, "C++", []byte(`#include <iostream>
#include <vector>
#include <algorithm>

class Solution {
public:
    int maxSubArray(std::vector<int>& nums) {
        int maxSum = nums[0];
        int currentSum = nums[0];
        for (int i = 1; i < nums.size(); i++) {
            currentSum = std::max(nums[i], currentSum + nums[i]);
            maxSum = std::max(maxSum, currentSum);
        }
        return maxSum;
    }
};

int main() {
    Solution sol;
    std::vector<int> nums = {-2, 1, -3, 4, -1, 2, 1, -5, 4};
    std::cout << "Max subarray sum: " << sol.maxSubArray(nums) << std::endl;
    return 0;
}
`), "cpp")
}

func TestLang_C(t *testing.T) {
	assertCode(t, "C", []byte(`#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    char name[64];
    int age;
} Person;

Person* create_person(const char* name, int age) {
    Person* p = (Person*)malloc(sizeof(Person));
    if (p == NULL) {
        return NULL;
    }
    strncpy(p->name, name, sizeof(p->name) - 1);
    p->age = age;
    return p;
}

int main() {
    Person* p = create_person("Alice", 30);
    if (p != NULL) {
        printf("Name: %s, Age: %d\n", p->name, p->age);
        free(p);
    }
    return 0;
}
`), "c")
}

func TestLang_Shell(t *testing.T) {
	assertCode(t, "Shell", []byte(`#!/bin/bash
set -euo pipefail

LOG_DIR="/var/log/app"
RETENTION_DAYS=30

cleanup_logs() {
    local dir="$1"
    local days="$2"
    if [ ! -d "$dir" ]; then
        echo "Directory $dir does not exist"
        return 1
    fi
    find "$dir" -name "*.log" -mtime +"$days" -delete
    echo "Cleaned logs older than $days days from $dir"
}

for dir in "$LOG_DIR" "/tmp/logs"; do
    if [ -d "$dir" ]; then
        cleanup_logs "$dir" "$RETENTION_DAYS"
    fi
done

echo "Cleanup complete at $(date)"
`), "shell")
}

func TestLang_SQL(t *testing.T) {
	assertCode(t, "SQL", []byte(`CREATE TABLE users (
    id SERIAL PRIMARY KEY,
    name VARCHAR(255) NOT NULL,
    email VARCHAR(255) UNIQUE NOT NULL,
    created_at TIMESTAMP DEFAULT NOW()
);

CREATE TABLE orders (
    id SERIAL PRIMARY KEY,
    user_id INTEGER REFERENCES users(id),
    total DECIMAL(10, 2) NOT NULL,
    status VARCHAR(50) DEFAULT 'pending'
);

SELECT u.name, COUNT(o.id) as order_count, SUM(o.total) as total_spent
FROM users u
LEFT JOIN orders o ON o.user_id = u.id
WHERE u.created_at > '2024-01-01'
GROUP BY u.name
HAVING COUNT(o.id) > 0
ORDER BY total_spent DESC;
`), "sql")
}

func TestLang_Java(t *testing.T) {
	assertCode(t, "Java", []byte(`import java.util.ArrayList;
import java.util.List;

public class UserService {
    private final List<User> users = new ArrayList<>();

    public User createUser(String name, String email) {
        User user = new User(name, email);
        users.add(user);
        System.out.println("Created user: " + name);
        return user;
    }

    public User findByEmail(String email) {
        for (User user : users) {
            if (user.getEmail().equals(email)) {
                return user;
            }
        }
        return null;
    }
}
`), "java")
}

// --- Markup language identification ---

func TestLang_HTML(t *testing.T) {
	assertCode(t, "HTML", []byte(`<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>Dashboard</title>
</head>
<body>
    <header class="main-header">
        <nav id="nav">
            <ul>
                <li><a href="/">Home</a></li>
                <li><a href="/about">About</a></li>
            </ul>
        </nav>
    </header>
    <main>
        <h1>Welcome</h1>
        <p>Hello world.</p>
    </main>
</body>
</html>
`), "html")
}

func TestLang_XML(t *testing.T) {
	assertCode(t, "XML", []byte(`<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
    <modelVersion>4.0.0</modelVersion>
    <groupId>com.example</groupId>
    <artifactId>ransomstop-agent</artifactId>
    <version>1.0.0</version>
    <dependencies>
        <dependency>
            <groupId>org.springframework.boot</groupId>
            <artifactId>spring-boot-starter-web</artifactId>
        </dependency>
    </dependencies>
</project>
`), "xml/pom")
}

func TestLang_SVG(t *testing.T) {
	assertCode(t, "SVG", []byte(`<?xml version="1.0" encoding="UTF-8"?>
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 200 200" width="200" height="200">
    <defs>
        <linearGradient id="grad1" x1="0%" y1="0%" x2="100%" y2="100%">
            <stop offset="0%" style="stop-color:#3b82f6;stop-opacity:1" />
            <stop offset="100%" style="stop-color:#8b5cf6;stop-opacity:1" />
        </linearGradient>
    </defs>
    <circle cx="100" cy="100" r="80" fill="url(#grad1)"/>
    <text x="100" y="108" text-anchor="middle" fill="white" font-size="24">RS</text>
</svg>
`), "svg")
}

func TestLang_CSS(t *testing.T) {
	assertCode(t, "CSS", []byte(`/* Base styles */
*, *::before, *::after {
    box-sizing: border-box;
    margin: 0;
    padding: 0;
}

:root {
    --primary: #3b82f6;
    --bg-dark: #0f172a;
}

body {
    font-family: 'Inter', sans-serif;
    background-color: var(--bg-dark);
    line-height: 1.6;
}

.container {
    max-width: 1200px;
    margin: 0 auto;
}

.header {
    display: flex;
    justify-content: space-between;
}

@media (max-width: 768px) {
    .card-grid { grid-template-columns: 1fr; }
}
`), "css")
}

// --- Minified ---

func TestMinified_JS(t *testing.T) {
	assertCode(t, "Minified JS", []byte(`!function(e,t){"use strict";var n=function(e){return e&&e.__esModule?e:{default:e}};Object.defineProperty(t,"__esModule",{value:!0});var r=n(require("react")),o=n(require("react-dom"));function a(e,t){for(var n=0;n<t.length;n++){var r=t[n];r.enumerable=r.enumerable||!1;r.configurable=!0;if("value"in r)r.writable=!0;Object.defineProperty(e,r.key,r)}}var i=function(){function e(t){this.state={count:0,items:[]};this.el=document.getElementById(t)}var t=e.prototype;t.init=function(){var e=this;this.el.addEventListener("click",function(){e.setState({count:e.state.count+1})});this.render()};return e}();t.default=i;`), "")
}

func TestMinified_CSS(t *testing.T) {
	assertCode(t, "Minified CSS", []byte(`*,*::before,*::after{box-sizing:border-box;margin:0;padding:0}:root{--primary:#3b82f6;--bg:#0f172a;--text:#f8fafc}body{font-family:'Inter',sans-serif;background:var(--bg);color:var(--text);line-height:1.6}.container{max-width:1200px;margin:0 auto;padding:0 1.5rem}.header{display:flex;justify-content:space-between;align-items:center}.btn{background:var(--primary);color:#fff;border:none;padding:.75rem 1.5rem;cursor:pointer}@media(max-width:768px){.grid{grid-template-columns:1fr}}`), "")
}

func TestMinified_HTML(t *testing.T) {
	assertCode(t, "Minified HTML", []byte(`<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8"><title>App</title></head><body><header class="main-header"><nav id="nav"><ul class="nav-list"><li><a href="/">Home</a></li><li><a href="/about">About</a></li></ul></nav></header><main class="content"><section id="hero"><h1>Welcome</h1><p>Settings.</p><button type="submit" class="btn">Go</button></section></main><footer><p>&copy; 2024</p></footer></body></html>`), "")
}

// --- Not code ---

// helper for structured data
func assertStructured(t *testing.T, name string, content []byte, expectFormat string) {
	t.Helper()
	r := Detect(content, 32)
	if !r.IsStructured {
		t.Errorf("%s: not detected as structured (IsCode=%v lang=%s conf=%.2f)",
			name, r.IsCode, r.Language, r.Confidence)
		return
	}
	if expectFormat != "" && r.Language != expectFormat {
		t.Errorf("%s: format=%q, expected=%q", name, r.Language, expectFormat)
	}
	t.Logf("%s: format=%s confidence=%.2f", name, r.Language, r.Confidence)
}

// --- Structured data tests ---

func TestStructured_TinyJSON(t *testing.T) {
	assertStructured(t, "Tiny JSON",
		[]byte(`{"name": "test", "version": "1.0.0", "description": "A test configuration file"}`),
		"json")
}

func TestStructured_SmallJSON(t *testing.T) {
	assertStructured(t, "Small JSON",
		[]byte(`{"name":"ransomstop","version":"2.1.0","main":"dist/index.js","scripts":{"build":"tsc","test":"jest","lint":"eslint src/"},"dependencies":{"express":"^4.18.2","winston":"^3.11.0"}}`),
		"json")
}

func TestStructured_FormattedJSON(t *testing.T) {
	assertStructured(t, "Formatted JSON", []byte(`{
    "users": [
        {"id": 1, "name": "Alice", "active": true},
        {"id": 2, "name": "Bob", "active": false},
        {"id": 3, "name": "Charlie", "active": true}
    ],
    "metadata": {
        "total": 3,
        "page": 1,
        "per_page": 10
    }
}`), "json")
}

func TestStructured_SingleLineJSON(t *testing.T) {
	assertStructured(t, "Single-line JSON",
		[]byte(`{"users":[{"id":1,"name":"Alice","email":"alice@example.com","active":true}],"total":1,"page":1}`),
		"json")
}

func TestStructured_JSONArray(t *testing.T) {
	assertStructured(t, "JSON array",
		[]byte(`[{"id":1,"name":"Alice"},{"id":2,"name":"Bob"},{"id":3,"name":"Charlie"}]`),
		"json")
}

func TestStructured_NDJSON(t *testing.T) {
	assertStructured(t, "NDJSON", []byte(`{"ts":"2024-01-15T10:30:00Z","level":"info","msg":"server started","port":8080}
{"ts":"2024-01-15T10:30:01Z","level":"info","msg":"connected to database","host":"db.internal"}
{"ts":"2024-01-15T10:30:02Z","level":"warn","msg":"high memory usage","used_mb":3840}
{"ts":"2024-01-15T10:30:05Z","level":"error","msg":"request timeout","path":"/api/v1/users"}
`), "json")
}

func TestStructured_YAML(t *testing.T) {
	assertStructured(t, "YAML", []byte(`---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: ransomstop-agent
  namespace: security
  labels:
    app: ransomstop
spec:
  replicas: 3
  selector:
    matchLabels:
      app: ransomstop
`), "yaml")
}

func TestStructured_YAMLNoDocStart(t *testing.T) {
	assertStructured(t, "YAML no ---", []byte(`name: ransomstop
version: 2.1.0
description: Endpoint ransomware detection
dependencies:
  express: ^4.18.2
  winston: ^3.11.0
  uuid: ^9.0.0
scripts:
  build: tsc
  test: jest --coverage
`), "yaml")
}

func TestStructured_TOML(t *testing.T) {
	assertStructured(t, "TOML", []byte(`[package]
name = "ransomstop"
version = "2.1.0"
edition = "2021"

[dependencies]
tokio = { version = "1.35", features = ["full"] }
serde = { version = "1.0", features = ["derive"] }

[profile.release]
opt-level = 3
lto = true
`), "toml")
}

func TestStructured_CSV(t *testing.T) {
	assertStructured(t, "CSV", []byte(`id,name,email,department,salary
1,Alice Johnson,alice@example.com,Engineering,125000
2,Bob Smith,bob@example.com,Marketing,95000
3,Charlie Brown,charlie@example.com,Engineering,130000
4,Diana Prince,diana@example.com,Sales,105000
`), "csv")
}

func TestStructured_TSV(t *testing.T) {
	assertStructured(t, "TSV", []byte("id\tname\temail\tdepartment\n1\tAlice\talice@ex.com\tEng\n2\tBob\tbob@ex.com\tMkt\n3\tCharlie\tcharlie@ex.com\tEng\n"), "tsv")
}

func TestStructured_Env(t *testing.T) {
	assertStructured(t, ".env", []byte(`DATABASE_URL=postgres://localhost:5432/mydb
REDIS_URL=redis://localhost:6379
API_KEY=sk-1234567890abcdef
LOG_LEVEL=info
PORT=8080
NODE_ENV=production
`), "env")
}

func TestStructured_INI(t *testing.T) {
	assertStructured(t, "INI", []byte(`[database]
host = localhost
port = 5432
name = mydb

[redis]
host = localhost
port = 6379

[logging]
level = info
format = json
`), "ini")
}

// --- Not code, not structured ---

func TestNotCode_Prose(t *testing.T) {
	assertNotCode(t, "Prose", []byte(`The morning sun cast long shadows across the valley floor as Sarah 
made her way down the winding path. She had been walking for hours, 
her thoughts drifting between the conversation she had left behind 
and the uncertain road ahead. The air was cool and crisp, carrying 
with it the scent of pine and distant rain.

She paused at a bend in the trail where a large boulder offered a 
place to rest. From here she could see the river below, its surface 
glinting in the early light. A hawk circled overhead, riding the 
thermals with effortless grace.

It occurred to her that she had never truly been alone before. Not 
like this. Not with nothing but her own thoughts and the sound of 
the wind in the trees. It was both terrifying and exhilarating in 
equal measure, and she found herself smiling despite the uncertainty 
of what lay ahead.
`))
}

func TestNotCode_RandomBytes(t *testing.T) {
	data := make([]byte, 512)
	for i := range data {
		data[i] = byte((i*97 + 131) % 256)
	}
	assertNotCode(t, "RandomBytes", data)
}

func TestNotCode_EncryptedLooking(t *testing.T) {
	data := make([]byte, 1024)
	state := uint64(0xDEADBEEF)
	for i := range data {
		state = state*6364136223846793005 + 1442695040888963407
		data[i] = byte(state >> 33)
	}
	r := Detect(data, 32)
	assertNotCode(t, "Encrypted", data)
	t.Logf("Encrypted entropy: %.2f", r.Scores.Entropy)
}

func TestNotCode_TooSmall(t *testing.T) {
	assertNotCode(t, "TooSmall", []byte("hi"))
}

// --- Benchmark ---

func BenchmarkDetect(b *testing.B) {
	code := []byte(`package main

import "fmt"

func fibonacci(n int) int {
	if n <= 1 {
		return n
	}
	return fibonacci(n-1) + fibonacci(n-2)
}

func main() {
	for i := 0; i < 20; i++ {
		fmt.Printf("fib(%d) = %d\n", i, fibonacci(i))
	}
}
`)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		Detect(code, 32)
	}
}
