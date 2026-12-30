
const RECOVERY_EMAIL = "antechsolution665@gmail.com";

const json = (data, status = 200) =>
  Response.json(data, { status });

function randomSalt() {
  const bytes = crypto.getRandomValues(new Uint8Array(16));
  return Array.from(bytes)
    .map(b => b.toString(16).padStart(2, "0"))
    .join("");
}

async function makeHash(value, salt) {
  const encoder = new TextEncoder();

  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(value),
    "PBKDF2",
    false,
    ["deriveBits"]
  );

  const bits = await crypto.subtle.deriveBits(
    {
      name: "PBKDF2",
      salt: encoder.encode(salt),
      iterations: 100000,
      hash: "SHA-256"
    },
    key,
    256
  );

  return Array.from(new Uint8Array(bits))
    .map(b => b.toString(16).padStart(2, "0"))
    .join("");
}

function safeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  if (a.length !== b.length) return false;

  let result = 0;
  for (let i = 0; i < a.length; i++) {
    result |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return result === 0;
}

async function verifyAdminPassword(request, env) {
  const password = request.headers.get("x-admin-password") || "";

  if (!password) return false;

  let saved = await env.DB.prepare(`
    SELECT password_hash, password_salt
    FROM admin_auth
    WHERE id = 1
  `).first();

  // প্রথম Login-এ পুরোনো ADMIN_PASSWORD থেকে Hash তৈরি
  if (!saved) {
    if (!env.ADMIN_PASSWORD ||
        !safeEqual(password, env.ADMIN_PASSWORD)) {
      return false;
    }

    const salt = randomSalt();
    const hash = await makeHash(password, salt);

    await env.DB.prepare(`
      INSERT OR IGNORE INTO admin_auth
      (id, password_hash, password_salt)
      VALUES (1, ?, ?)
    `).bind(hash, salt).run();

    saved = await env.DB.prepare(`
      SELECT password_hash, password_salt
      FROM admin_auth
      WHERE id = 1
    `).first();
  }

  if (!saved) return false;

  const enteredHash = await makeHash(password, saved.password_salt);
  return safeEqual(enteredHash, saved.password_hash);
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;

    const isAdmin = () => verifyAdminPassword(request, env);

    // =========================
    // HEALTH CHECK
    // =========================

    if (request.method === "GET" && path === "/api/health") {
      return json({
        success: true,
        message: "ANTECH API is running"
      });
    }

    // =========================
    // SEND PASSWORD RESET OTP
    // =========================

    if (
      request.method === "POST" &&
      path === "/api/admin/forgot-password"
    ) {
      let otpStage = "starting";
      try {
        otpStage = "checking email service";
        if (!env.RESEND_API_KEY) {
          return json({
            success: false,
            message: "Email service is not configured"
          }, 500);
        }

        otpStage = "reading request";
        const data = await request.json();
        const email = String(data.email || "").trim().toLowerCase();

        if (email !== RECOVERY_EMAIL) {
          return json({
            success: false,
            message: "If the recovery email is valid, an OTP will be sent."
          });
        }

        otpStage = "checking OTP rate limit";
        const now = Math.floor(Date.now() / 1000);

        const previous = await env.DB.prepare(`
          SELECT last_sent_at
          FROM admin_password_otp
          WHERE id = 1
        `).first();

        if (previous && now - previous.last_sent_at < 60) {
          return json({
            success: false,
            message: "Please wait 60 seconds before requesting another OTP."
          }, 429);
        }

        otpStage = "creating random OTP";
        const random = new Uint32Array(1);
        crypto.getRandomValues(random);
        const otp = String(random[0] % 1000000).padStart(6, "0");

        otpStage = "creating OTP salt";
        const salt = randomSalt();

        otpStage = "hashing OTP";
        const otpHash = await makeHash(otp, salt);

        otpStage = "saving OTP in database";
        await env.DB.prepare(`
          INSERT INTO admin_password_otp
          (id, otp_hash, otp_salt, expires_at, attempts, last_sent_at)
          VALUES (1, ?, ?, ?, 0, ?)
          ON CONFLICT(id) DO UPDATE SET
            otp_hash = excluded.otp_hash,
            otp_salt = excluded.otp_salt,
            expires_at = excluded.expires_at,
            attempts = 0,
            last_sent_at = excluded.last_sent_at
        `).bind(
          otpHash,
          salt,
          now + 600,
          now
        ).run();

        otpStage = "sending email through Resend";
        const emailResponse = await fetch(
          "https://api.resend.com/emails",
          {
            method: "POST",
            headers: {
              "Authorization": `Bearer ${env.RESEND_API_KEY}`,
              "Content-Type": "application/json"
            },
            body: JSON.stringify({
              from: "ANTECH SOLUTION <onboarding@resend.dev>",
              to: [RECOVERY_EMAIL],
              subject: "ANTECH SOLUTION Admin Password Reset OTP",
              html: `
                <div style="font-family:Arial;padding:20px">
                  <h2>ANTECH SOLUTION</h2>
                  <p>Your admin password reset OTP is:</p>
                  <h1 style="letter-spacing:8px">${otp}</h1>
                  <p>This OTP expires in 10 minutes.</p>
                  <p>If you did not request this, ignore this email.</p>
                </div>
              `
            })
          }
        );

        if (!emailResponse.ok) {
          await env.DB.prepare(`
            DELETE FROM admin_password_otp WHERE id = 1
          `).run();

          console.error(
            "Resend email error:",
            emailResponse.status,
            await emailResponse.text()
          );

          return json({
            success: false,
            message: "Could not send OTP. Check email service configuration."
          }, 502);
        }

        return json({
          success: true,
          message: "OTP sent to your recovery email."
        });

      } catch (error) {
        console.error("Forgot password error at stage:", otpStage, error);

        return json({
          success: false,
          message: "Could not process OTP request. Stage: " + otpStage + ". Error: " + String(error && error.name || "Error") + " - " + String(error && error.message || error)
        }, 500);
      }
    }

    // =========================
    // VERIFY OTP AND RESET PASSWORD
    // =========================

    if (
      request.method === "POST" &&
      path === "/api/admin/reset-password"
    ) {
      try {
        const data = await request.json();

        const email = String(data.email || "").trim().toLowerCase();
        const otp = String(data.otp || "").trim();
        const newPassword = String(data.newPassword || "");

        if (email !== RECOVERY_EMAIL) {
          return json({
            success: false,
            message: "Invalid recovery request."
          }, 400);
        }

        if (!/^[0-9]{6}$/.test(otp)) {
          return json({
            success: false,
            message: "Enter a valid 6-digit OTP."
          }, 400);
        }

        if (
          newPassword.length < 10 ||
          newPassword.length > 128
        ) {
          return json({
            success: false,
            message: "Password must be 10 to 128 characters long."
          }, 400);
        }

        const record = await env.DB.prepare(`
          SELECT otp_hash, otp_salt, expires_at, attempts
          FROM admin_password_otp
          WHERE id = 1
        `).first();

        if (!record) {
          return json({
            success: false,
            message: "OTP not found. Request a new OTP."
          }, 400);
        }

        const now = Math.floor(Date.now() / 1000);

        if (now > record.expires_at) {
          await env.DB.prepare(`
            DELETE FROM admin_password_otp WHERE id = 1
          `).run();

          return json({
            success: false,
            message: "OTP expired. Request a new OTP."
          }, 400);
        }

        if (record.attempts >= 5) {
          await env.DB.prepare(`
            DELETE FROM admin_password_otp WHERE id = 1
          `).run();

          return json({
            success: false,
            message: "Too many attempts. Request a new OTP."
          }, 429);
        }

        await env.DB.prepare(`
          UPDATE admin_password_otp
          SET attempts = attempts + 1
          WHERE id = 1
        `).run();

        const enteredHash = await makeHash(otp, record.otp_salt);

        if (!safeEqual(enteredHash, record.otp_hash)) {
          return json({
            success: false,
            message: "Incorrect OTP."
          }, 400);
        }

        const salt = randomSalt();
        const passwordHash = await makeHash(newPassword, salt);

        await env.DB.prepare(`
          INSERT INTO admin_auth
          (id, password_hash, password_salt, updated_at)
          VALUES (1, ?, ?, CURRENT_TIMESTAMP)
          ON CONFLICT(id) DO UPDATE SET
            password_hash = excluded.password_hash,
            password_salt = excluded.password_salt,
            updated_at = CURRENT_TIMESTAMP
        `).bind(passwordHash, salt).run();

        await env.DB.prepare(`
          DELETE FROM admin_password_otp WHERE id = 1
        `).run();

        return json({
          success: true,
          message: "Admin password changed successfully."
        });

      } catch (error) {
        console.error("Password reset error:", error);

        return json({
          success: false,
          message: "Could not reset password."
        }, 500);
      }
    }

    // =========================
    // PRODUCT MANAGEMENT
    // =========================

    // Get products (Public)
    if (request.method === "GET" && path === "/api/products") {
      try {
        const result = await env.DB.prepare(`
          SELECT id, name, description, price, stock, image, created_at
          FROM products
          ORDER BY id DESC
        `).all();

        return json({
          success: true,
          products: result.results
        });

      } catch (error) {
        console.error("Get products error:", error);

        return json({
          success: false,
          message: "Could not load products"
        }, 500);
      }
    }

    // Add product (Admin only)
    if (request.method === "POST" && path === "/api/products") {
      if (!(await isAdmin())) {
        return json({ success: false, message: "Unauthorized" }, 401);
      }

      try {
        const data = await request.json();

        const name = String(data.name || "").trim();
        const description = String(data.description || "").trim();
        const price = Number(data.price);
        const stock = Number(data.stock);
        const imageUrl = String(data.image_url || "").trim();

        if (
          !name ||
          name.length > 150 ||
          !Number.isSafeInteger(price) ||
          price < 0 ||
          !Number.isSafeInteger(stock) ||
          stock < 0 ||
          description.length > 2000 ||
          imageUrl.length > 1000
        ) {
          return json({
            success: false,
            message: "Invalid product details"
          }, 400);
        }

        if (imageUrl) {
          let parsedUrl;

          try {
            parsedUrl = new URL(imageUrl);
          } catch {
            return json({
              success: false,
              message: "Invalid image URL"
            }, 400);
          }

          if (!["http:", "https:"].includes(parsedUrl.protocol)) {
            return json({
              success: false,
              message: "Image URL must use HTTP or HTTPS"
            }, 400);
          }
        }

        // Database column is "image", not "image_url"
        const result = await env.DB.prepare(`
          INSERT INTO products
          (name, description, price, stock, image)
          VALUES (?, ?, ?, ?, ?)
        `).bind(
          name,
          description,
          price,
          stock,
          imageUrl || null
        ).run();

        return json({
          success: true,
          message: "Product added successfully",
          productId: result.meta.last_row_id
        });

      } catch (error) {
        console.error("Add product error:", error);

        return json({
          success: false,
          message: "Could not add product"
        }, 500);
      }
    }

    // Update or delete product
    const productMatch = path.match(/^\/api\/products\/(\d+)$/);

    if (productMatch && request.method === "PATCH") {
      if (!(await isAdmin())) {
        return json({ success: false, message: "Unauthorized" }, 401);
      }

      try {
        const id = Number(productMatch[1]);
        const data = await request.json();

        const fields = [];
        const values = [];

        if (data.name !== undefined) {
          const name = String(data.name).trim();

          if (!name || name.length > 150) {
            return json({
              success: false,
              message: "Invalid product name"
            }, 400);
          }

          fields.push("name = ?");
          values.push(name);
        }

        if (data.description !== undefined) {
          const description = String(data.description);

          if (description.length > 2000) {
            return json({
              success: false,
              message: "Description too long"
            }, 400);
          }

          fields.push("description = ?");
          values.push(description);
        }

        if (data.price !== undefined) {
          const price = Number(data.price);

          if (!Number.isSafeInteger(price) || price < 0) {
            return json({
              success: false,
              message: "Invalid price"
            }, 400);
          }

          fields.push("price = ?");
          values.push(price);
        }

        if (data.stock !== undefined) {
          const stock = Number(data.stock);

          if (!Number.isSafeInteger(stock) || stock < 0) {
            return json({
              success: false,
              message: "Invalid stock"
            }, 400);
          }

          fields.push("stock = ?");
          values.push(stock);
        }

        if (data.image_url !== undefined) {
          const imageUrl = String(data.image_url).trim();

          if (imageUrl.length > 1000) {
            return json({
              success: false,
              message: "Image URL too long"
            }, 400);
          }

          if (imageUrl) {
            let parsedUrl;

            try {
              parsedUrl = new URL(imageUrl);
            } catch {
              return json({
                success: false,
                message: "Invalid image URL"
              }, 400);
            }

            if (!["http:", "https:"].includes(parsedUrl.protocol)) {
              return json({
                success: false,
                message: "Invalid image URL"
              }, 400);
            }
          }

          // Update the actual D1 column "image"
          fields.push("image = ?");
          values.push(imageUrl || null);
        }

        if (fields.length === 0) {
          return json({
            success: false,
            message: "No changes provided"
          }, 400);
        }

        values.push(id);

        const result = await env.DB.prepare(`
          UPDATE products
          SET ${fields.join(", ")}
          WHERE id = ?
        `).bind(...values).run();

        if (result.meta.changes === 0) {
          return json({
            success: false,
            message: "Product not found"
          }, 404);
        }

        return json({
          success: true,
          message: "Product updated successfully"
        });

      } catch (error) {
        console.error("Update product error:", error);

        return json({
          success: false,
          message: "Could not update product"
        }, 500);
      }
    }

    if (productMatch && request.method === "DELETE") {
      if (!(await isAdmin())) {
        return json({ success: false, message: "Unauthorized" }, 401);
      }

      try {
        const id = Number(productMatch[1]);

        const result = await env.DB.prepare(`
          DELETE FROM products WHERE id = ?
        `).bind(id).run();

        if (result.meta.changes === 0) {
          return json({
            success: false,
            message: "Product not found"
          }, 404);
        }

        return json({
          success: true,
          message: "Product deleted successfully"
        });

      } catch (error) {
        console.error("Delete product error:", error);

        return json({
          success: false,
          message: "Could not delete product"
        }, 500);
      }
    }

    // =========================
    // PAYMENT MANAGEMENT
    // =========================

    if (request.method === "GET" && path === "/api/payments") {
      if (!(await isAdmin())) {
        return json({ success: false, message: "Unauthorized" }, 401);
      }

      try {
        const result = await env.DB.prepare(`
          SELECT id AS order_id, customer_name AS customer, phone,
                 total_amount AS amount, status AS order_status,
                 payment_method, payment_status, created_at
          FROM orders
          ORDER BY id DESC
        `).all();

        return json({ success: true, payments: result.results });
      } catch (error) {
        console.error("Get payments error:", error);
        return json({ success: false, message: "Could not load payments. Check payment database columns." }, 500);
      }
    }

    const paymentMatch = path.match(/^\/api\/payments\/(\d+)$/);

    if (request.method === "PATCH" && paymentMatch) {
      if (!(await isAdmin())) {
        return json({ success: false, message: "Unauthorized" }, 401);
      }

      try {
        const id = Number(paymentMatch[1]);
        const data = await request.json();
        const allowed = ["Pending", "Paid", "Failed", "Refunded"];

        if (!allowed.includes(data.payment_status)) {
          return json({ success: false, message: "Invalid payment status" }, 400);
        }

        const result = await env.DB.prepare(`
          UPDATE orders SET payment_status = ?
          WHERE id = ?
        `).bind(data.payment_status, id).run();

        if (result.meta.changes !== 1) {
          return json({ success: false, message: "Order not found" }, 404);
        }

        return json({ success: true, message: "Payment status updated" });
      } catch (error) {
        console.error("Update payment error:", error);
        return json({ success: false, message: "Could not update payment status" }, 500);
      }
    }

    // =========================
    // PUBLIC CUSTOMER ORDER TRACKING
    // =========================

    if (request.method === "GET" && path === "/api/track-order") {
      try {
        const orderId = Number(url.searchParams.get("orderId"));
        const phone = String(url.searchParams.get("phone") || "").trim();

        if (!Number.isSafeInteger(orderId) || orderId < 1 ||
            !/^[0-9]{10}$/.test(phone)) {
          return json({ success: false, message: "Enter a valid Order ID and 10-digit mobile number." }, 400);
        }

        const order = await env.DB.prepare(`
          SELECT id, phone, total_amount AS amount, status, created_at, products
          FROM orders
          WHERE id = ? AND phone = ?
        `).bind(orderId, phone).first();

        if (!order) {
          return json({ success: false, message: "Order not found. Check the Order ID and mobile number." }, 404);
        }

        let items = [];
        try {
          items = JSON.parse(order.products || "[]");
          if (!Array.isArray(items)) items = [];
        } catch {
          items = [];
        }

        return json({
          success: true,
          order: {
            id: order.id,
            amount: order.amount,
            status: order.status,
            created_at: order.created_at,
            products: items.map(item => ({
              name: String(item.name || "Product"),
              quantity: Number(item.quantity) || 0
            }))
          }
        });
      } catch (error) {
        console.error("Track order error:", error);
        return json({ success: false, message: "Could not track order right now. Please try again." }, 500);
      }
    }

    // =========================
    // ORDER MANAGEMENT
    // =========================

    // Get all orders (Admin only)
    if (request.method === "GET" && path === "/api/orders") {
      if (!(await isAdmin())) {
        return json({ success: false, message: "Unauthorized" }, 401);
      }

      try {
        const result = await env.DB.prepare(`
          SELECT
            id,
            customer_name AS customer,
            phone,
            address,
            total_amount AS amount,
            status,
            created_at,
            products,
            location,
            map_link,
            payment_method,
            payment_status
          FROM orders
          ORDER BY id DESC
        `).all();

        return json({
          success: true,
          orders: result.results
        });

      } catch (error) {
        console.error("Get orders error:", error);

        return json({
          success: false,
          message: "Could not load orders"
        }, 500);
      }
    }

    const orderMatch = path.match(/^\/api\/orders\/(\d+)$/);

    // Update order status
    if (request.method === "PATCH" && orderMatch) {
      if (!(await isAdmin())) {
        return json({ success: false, message: "Unauthorized" }, 401);
      }

      try {
        const id = Number(orderMatch[1]);
        const data = await request.json();

        const allowedStatuses = [
          "Pending",
          "Processing",
          "Shipped",
          "Delivered",
          "Cancelled"
        ];

        if (!allowedStatuses.includes(data.status)) {
          return json({
            success: false,
            message: "Invalid order status"
          }, 400);
        }

        const order = await env.DB.prepare(`
          SELECT products, status, stock_restored
          FROM orders WHERE id = ?
        `).bind(id).first();

        if (!order) {
          return json({ success: false, message: "Order not found" }, 404);
        }

        if (data.status === "Cancelled" && order.status !== "Cancelled" && Number(order.stock_restored) === 0) {
          const items = JSON.parse(order.products || "[]");
          const restore = [];
          for (const item of items) {
            const productId = Number(item.id);
            const quantity = Number(item.quantity);
            if (Number.isSafeInteger(productId) && productId > 0 &&
                Number.isSafeInteger(quantity) && quantity > 0) {
              restore.push(env.DB.prepare(`
                UPDATE products SET stock = stock + ?
              WHERE id = ? AND EXISTS (
                SELECT 1 FROM orders WHERE id = ? AND stock_restored = 0
              )
              `).bind(quantity, productId, id));
            }
          }
          restore.push(env.DB.prepare(`
            UPDATE orders SET status = ?, stock_restored = 1
            WHERE id = ? AND stock_restored = 0
          `).bind(data.status, id));
          await env.DB.batch(restore);
        } else {
          await env.DB.prepare(`
            UPDATE orders SET status = ? WHERE id = ?
          `).bind(data.status, id).run();
        }

        return json({ success: true, message: "Order status updated" });

      } catch (error) {
        console.error("Update order error:", error);

        return json({
          success: false,
          message: "Could not update order"
        }, 500);
      }
    }

    // Delete order
    if (request.method === "DELETE" && orderMatch) {
      if (!(await isAdmin())) {
        return json({ success: false, message: "Unauthorized" }, 401);
      }

      try {
        const id = Number(orderMatch[1]);

        const order = await env.DB.prepare(`
          SELECT products, stock_restored FROM orders WHERE id = ?
        `).bind(id).first();

        if (!order) {
          return json({ success: false, message: "Order not found" }, 404);
        }

        await env.DB.prepare(`
          DELETE FROM orders WHERE id = ?
        `).bind(id).run();

        if (Number(order.stock_restored) === 0) {
          const items = JSON.parse(order.products || "[]");
          const restore = [];
          for (const item of items) {
            const productId = Number(item.id);
            const quantity = Number(item.quantity);
            if (Number.isSafeInteger(productId) && productId > 0 &&
                Number.isSafeInteger(quantity) && quantity > 0) {
              restore.push(env.DB.prepare(`
                UPDATE products SET stock = stock + ? WHERE id = ?
              `).bind(quantity, productId));
            }
          }
          if (restore.length) await env.DB.batch(restore);
        }

        return json({ success: true, message: "Order deleted successfully" });

      } catch (error) {
        console.error("Delete order error:", error);

        return json({
          success: false,
          message: "Could not delete order"
        }, 500);
      }
    }

    // =========================
    // SAVE CUSTOMER ORDER
    // =========================

    if (request.method === "POST" && path === "/api/orders") {
      try {
        const data = await request.json();

        const {
          customer,
          phone,
          address,
          products,
          amount,
          location,
          mapLink
        } = data;

        if (
          !customer ||
          !phone ||
          !address ||
          !Array.isArray(products) ||
          products.length === 0 ||
          products.length > 50
        ) {
          return json({
            success: false,
            message: "Invalid order details"
          }, 400);
        }

        if (!/^[0-9]{10}$/.test(String(phone))) {
          return json({
            success: false,
            message: "Invalid phone number"
          }, 400);
        }

        const requested = products.map(p => ({
          id: Number(p.id),
          quantity: Number(p.quantity)
        }));

        if (requested.some(p =>
          !Number.isSafeInteger(p.id) || p.id <= 0 ||
          !Number.isSafeInteger(p.quantity) || p.quantity < 1
        )) {
          return json({ success: false, message: "Invalid product selection" }, 400);
        }

        const quantities = new Map();
        for (const item of requested) {
          quantities.set(item.id, (quantities.get(item.id) || 0) + item.quantity);
        }

        const safeProducts = [];
        for (const [productId, quantity] of quantities) {
          const product = await env.DB.prepare(`
            SELECT id, name, price, stock FROM products WHERE id = ?
          `).bind(productId).first();

          if (!product || Number(product.stock) < quantity) {
            return json({
              success: false,
              message: "A product is unavailable or has insufficient stock: " + (product?.name || productId)
            }, 409);
          }

          safeProducts.push({
            id: Number(product.id),
            name: product.name,
            price: Number(product.price),
            quantity
          });
        }

        const total = safeProducts.reduce(
          (sum, p) => sum + p.price * p.quantity,
          0
        );

        if (!Number.isSafeInteger(total) || total !== Number(amount)) {
          return json({ success: false, message: "Cart total has changed. Please refresh and try again." }, 400);
        }

        const deducted = [];
        try {
          for (const item of safeProducts) {
            const update = await env.DB.prepare(`
              UPDATE products SET stock = stock - ?
              WHERE id = ? AND stock >= ? AND price = ?
            `).bind(item.quantity, item.id, item.quantity, item.price).run();

            if (update.meta.changes !== 1) {
              throw new Error("Stock or price changed for product " + item.id);
            }
            deducted.push(item);
          }

          const result = await env.DB.prepare(`
            INSERT INTO orders
            (
              customer_name, phone, address, total_amount, products,
              status, location, map_link, stock_restored, payment_method,
              payment_status, created_at
            )
            VALUES (?, ?, ?, ?, ?, 'Pending', ?, ?, 0, 'COD', 'Pending', CURRENT_TIMESTAMP)
          `).bind(
            String(customer).slice(0, 150),
            String(phone),
            String(address).slice(0, 1000),
            total,
            JSON.stringify(safeProducts),
            location ? String(location).slice(0, 200) : null,
            mapLink ? String(mapLink).slice(0, 500) : null
          ).run();

          return json({
            success: true,
            message: "Order received successfully",
            orderId: result.meta.last_row_id
          });
        } catch (orderError) {
          for (const item of deducted) {
            await env.DB.prepare(`
              UPDATE products SET stock = stock + ? WHERE id = ?
            `).bind(item.quantity, item.id).run();
          }
          throw orderError;
        }

        return json({
          success: true,
          message: "Order received successfully",
          orderId: result.meta.last_row_id
        });

      } catch (error) {
        console.error("Order save error:", error);

        return json({
          success: false,
          message: "Could not save order. Please try again."
        }, 500);
      }
    }

    // =========================
    // SERVE WEBSITE FILES
    // =========================

    return env.ASSETS.fetch(request);
  }
};
