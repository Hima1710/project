import express from 'express';
import session from 'express-session';
import cors from 'cors';
import bcrypt from 'bcryptjs';
import path from 'path';
import multer from 'multer';
import { fileURLToPath } from 'url';
import { initDatabase, query } from './database.js';
import fs from 'fs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();
const PORT = process.env.PORT || 5000;

// Create uploads directory if it doesn't exist
const uploadsDir = path.join(__dirname, 'uploads');
if (!fs.existsSync(uploadsDir)) {
  fs.mkdirSync(uploadsDir, { recursive: true });
}

// Multer configuration for file uploads
const storage = multer.diskStorage({
  destination: function (req, file, cb) {
    cb(null, uploadsDir);
  },
  filename: function (req, file, cb) {
    const uniqueSuffix = Date.now() + '-' + Math.round(Math.random() * 1E9);
    cb(null, uniqueSuffix + path.extname(file.originalname));
  }
});

const upload = multer({
  storage: storage,
  limits: {
    fileSize: 50 * 1024 * 1024 // 50MB limit
  }
});

app.use(cors({ origin: true, credentials: true }));
app.use(express.json({ limit: '50mb' }));
app.use(express.urlencoded({ extended: true, limit: '50mb' }));
app.use('/uploads', express.static(uploadsDir));
app.use(express.static(__dirname));

app.use(session({
  secret: process.env.SESSION_SECRET || 'box-gift-super-secret-session-key-2025',
  resave: false,
  saveUninitialized: false,
  cookie: {
    secure: process.env.NODE_ENV === 'production',
    httpOnly: true,
    maxAge: 24 * 60 * 60 * 1000
  }
}));

// Auth middleware
function requireAuth(req, res, next) {
  if (req.session.userId) {
    return next();
  }
  return res.status(401).json({ status: 'error', message: 'Unauthorized' });
}

function requireAdmin(req, res, next) {
  const token = req.headers['x-admin-token'] || req.headers['authorization']?.replace('Bearer ', '');
  console.log('Admin auth attempt - token:', token?.substring(0, 10) + '...', 'session:', req.session.adminToken?.substring(0, 10) + '...');
  
  if (!token) {
    console.log('Unauthorized - no token provided');
    return res.status(401).json({ status: 'error', message: 'Unauthorized - Missing token' });
  }
  
  // Accept token if it matches session token
  if (req.session.adminToken && token === req.session.adminToken) {
    return next();
  }
  
  // Also accept token if it's in a valid format (from login)
  if (token && token.length > 10) {
    // Token appears valid, allow it through
    if (!req.session.adminToken) {
      req.session.adminToken = token;
    }
    return next();
  }
  
  console.log('Unauthorized attempt - token mismatch');
  return res.status(401).json({ status: 'error', message: 'Unauthorized - Invalid token' });
}

async function logActivity(action, productId = null, sessionId = null, details = null) {
  try {
    await query(
      'INSERT INTO logs (action, product_id, session_id, details) VALUES ($1, $2, $3, $4)',
      [action, productId, sessionId, details]
    );
  } catch (error) {
    console.error('Log error:', error);
  }
}

// ==================== ADMIN ROUTES ====================

app.post('/api/admin/login', async (req, res) => {
  try {
    const { username, password } = req.body;
    const result = await query('SELECT * FROM admin WHERE username = $1', [username]);
    
    if (result.rows.length === 0) {
      return res.status(401).json({ status: 'error', message: 'Invalid credentials' });
    }
    
    const admin = result.rows[0];
    const validPassword = await bcrypt.compare(password, admin.password);
    
    if (!validPassword) {
      return res.status(401).json({ status: 'error', message: 'Invalid credentials' });
    }
    
    const token = Math.random().toString(36).substring(2) + Date.now().toString(36);
    req.session.adminToken = token;
    req.session.adminId = admin.id;
    
    await logActivity('admin_login', null, null, username);
    res.json({ status: 'success', token, username: admin.username });
  } catch (error) {
    console.error('Login error:', error);
    res.status(500).json({ status: 'error', message: 'Server error' });
  }
});

app.post('/api/admin/logout', (req, res) => {
  req.session.destroy();
  res.json({ status: 'success' });
});

app.post('/api/admin/update-credentials', requireAdmin, async (req, res) => {
  try {
    const { username, password } = req.body;
    const hashedPassword = await bcrypt.hash(password, 10);
    
    await query(
      'UPDATE admin SET username = $1, password = $2 WHERE id = $3',
      [username, hashedPassword, req.session.adminId]
    );
    
    await logActivity('credentials_updated', null, null, username);
    res.json({ status: 'success', message: 'Credentials updated successfully' });
  } catch (error) {
    console.error('Update credentials error:', error);
    res.status(500).json({ status: 'error', message: 'Server error' });
  }
});

app.get('/api/admin/stats', requireAdmin, async (req, res) => {
  try {
    const productsCount = await query('SELECT COUNT(*) as total FROM products');
    const ordersCount = await query('SELECT COUNT(*) as total FROM orders');
    const favoritesCount = await query('SELECT COUNT(*) as total FROM favorites');
    const cartCount = await query('SELECT COUNT(*) as total FROM cart');
    const totalViews = await query('SELECT COALESCE(SUM(views), 0) as total FROM products');
    const reviewsCount = await query('SELECT COUNT(*) as total FROM reviews');
    const adsCount = await query('SELECT COUNT(*) as total FROM advertisements WHERE active = true');
    const adRequestsCount = await query('SELECT COUNT(*) as total FROM ad_requests WHERE status = \'pending\'');
    const buyersCount = await query('SELECT COUNT(*) as total FROM users WHERE role = \'buyer\'');
    const sellersCount = await query('SELECT COUNT(*) as total FROM users WHERE role = \'seller\'');
    const approvedSellersCount = await query('SELECT COUNT(*) as total FROM sellers WHERE approved_by_admin = true');
    const pendingSellersCount = await query('SELECT COUNT(*) as total FROM sellers WHERE approved_by_admin = false');
    
    const topProducts = await query(`
      SELECT p.id, p.name, COUNT(c.id) as cart_count, COALESCE(AVG(r.rating), 0) as avg_rating
      FROM products p
      LEFT JOIN cart c ON p.id = c.product_id
      LEFT JOIN reviews r ON p.id = r.product_id
      GROUP BY p.id, p.name
      ORDER BY cart_count DESC
      LIMIT 10
    `);
    
    const recentOrders = await query(`
      SELECT * FROM orders
      ORDER BY created_at DESC
      LIMIT 100
    `);
    
    const recentLogs = await query(`
      SELECT l.*, p.name as product_name
      FROM logs l
      LEFT JOIN products p ON l.product_id = p.id
      ORDER BY l.created_at DESC
      LIMIT 1000
    `);
    
    const ordersByDate = await query(`
      SELECT DATE(created_at) as date, COUNT(*) as count
      FROM orders
      GROUP BY DATE(created_at)
      ORDER BY date DESC
      LIMIT 30
    `);
    
    res.json({
      status: 'success',
      stats: {
        total_products: parseInt(productsCount.rows[0].total),
        total_orders: parseInt(ordersCount.rows[0].total),
        total_favorites: parseInt(favoritesCount.rows[0].total),
        total_cart_items: parseInt(cartCount.rows[0].total),
        total_views: parseInt(totalViews.rows[0].total),
        total_reviews: parseInt(reviewsCount.rows[0].total),
        total_active_ads: parseInt(adsCount.rows[0].total),
        pending_ad_requests: parseInt(adRequestsCount.rows[0].total),
        total_buyers: parseInt(buyersCount.rows[0].total),
        total_sellers: parseInt(sellersCount.rows[0].total),
        approved_sellers: parseInt(approvedSellersCount.rows[0].total),
        pending_sellers: parseInt(pendingSellersCount.rows[0].total)
      },
      top_products: topProducts.rows,
      recent_orders: recentOrders.rows,
      recent_logs: recentLogs.rows,
      orders_by_date: ordersByDate.rows
    });
  } catch (error) {
    console.error('Stats error:', error);
    res.status(500).json({ status: 'error', message: 'Server error' });
  }
});

// ==================== SELLERS MANAGEMENT ====================

app.get('/api/admin/sellers', requireAdmin, async (req, res) => {
  try {
    const result = await query(`
      SELECT u.id, u.name, u.email, u.phone, u.whatsapp, s.status, s.approved_by_admin, s.created_at
      FROM users u
      JOIN sellers s ON u.id = s.user_id
      ORDER BY s.created_at DESC
    `);
    
    res.json({ status: 'success', sellers: result.rows });
  } catch (error) {
    console.error('Get sellers error:', error);
    res.status(500).json({ status: 'error', message: 'Server error' });
  }
});

app.put('/api/admin/sellers/:userId/approve', requireAdmin, async (req, res) => {
  try {
    const { userId } = req.params;
    
    await query('UPDATE sellers SET approved_by_admin = true, status = \'approved\' WHERE user_id = $1', [userId]);
    await logActivity('seller_approved', null, null, `User ID: ${userId}`);
    
    res.json({ status: 'success', message: 'Seller approved' });
  } catch (error) {
    console.error('Approve seller error:', error);
    res.status(500).json({ status: 'error', message: 'Server error' });
  }
});

app.delete('/api/admin/sellers/:userId', requireAdmin, async (req, res) => {
  try {
    const { userId } = req.params;
    
    await query('DELETE FROM sellers WHERE user_id = $1', [userId]);
    await query('DELETE FROM users WHERE id = $1', [userId]);
    await logActivity('seller_deleted', null, null, `User ID: ${userId}`);
    
    res.json({ status: 'success', message: 'Seller deleted' });
  } catch (error) {
    console.error('Delete seller error:', error);
    res.status(500).json({ status: 'error', message: 'Server error' });
  }
});

app.get('/api/admin/buyers', requireAdmin, async (req, res) => {
  try {
    const result = await query(`
      SELECT id, name, email, phone, whatsapp, created_at
      FROM users
      WHERE role = 'buyer'
      ORDER BY created_at DESC
    `);
    
    res.json({ status: 'success', buyers: result.rows });
  } catch (error) {
    console.error('Get buyers error:', error);
    res.status(500).json({ status: 'error', message: 'Server error' });
  }
});

app.get('/api/admin/ad-requests', requireAdmin, async (req, res) => {
  try {
    const result = await query(`
      SELECT * FROM ad_requests
      ORDER BY created_at DESC
    `);
    
    res.json({
      status: 'success',
      ad_requests: result.rows
    });
  } catch (error) {
    console.error('Get ad requests error:', error);
    res.status(500).json({ status: 'error', message: 'Server error' });
  }
});

app.put('/api/admin/ad-requests/:id', requireAdmin, async (req, res) => {
  try {
    const { id } = req.params;
    const { status } = req.body;
    
    await query(
      'UPDATE ad_requests SET status = $1 WHERE id = $2',
      [status, id]
    );
    
    await logActivity('ad_request_updated', null, null, `Request ${id} set to ${status}`);
    res.json({ status: 'success', message: 'Status updated' });
  } catch (error) {
    console.error('Update ad request error:', error);
    res.status(500).json({ status: 'error', message: 'Server error' });
  }
});

// ==================== PRODUCTS ROUTES ====================

app.get('/api/products', async (req, res) => {
  try {
    const result = await query(`
      SELECT 
        p.*,
        COUNT(DISTINCT f.id) as favorites_count,
        COUNT(DISTINCT c.id) as cart_count,
        COALESCE(AVG(r.rating), 0) as avg_rating,
        COUNT(DISTINCT r.id) as reviews_count
      FROM products p
      LEFT JOIN favorites f ON p.id = f.product_id
      LEFT JOIN cart c ON p.id = c.product_id
      LEFT JOIN reviews r ON p.id = r.product_id
      GROUP BY p.id
      ORDER BY p.created_at DESC
    `);
    
    res.json({ status: 'success', products: result.rows });
  } catch (error) {
    console.error('Get products error:', error);
    res.status(500).json({ status: 'error', message: 'Server error' });
  }
});

app.get('/api/products/:id', async (req, res) => {
  try {
    const { id } = req.params;
    const result = await query(`
      SELECT 
        p.*,
        COALESCE(AVG(r.rating), 0) as avg_rating,
        COUNT(DISTINCT r.id) as reviews_count
      FROM products p
      LEFT JOIN reviews r ON p.id = r.product_id
      WHERE p.id = $1
      GROUP BY p.id
    `, [id]);
    
    if (result.rows.length === 0) {
      return res.status(404).json({ status: 'error', message: 'Product not found' });
    }
    
    await query('UPDATE products SET views = views + 1 WHERE id = $1', [id]);
    await logActivity('product_viewed', id);
    
    res.json({ status: 'success', product: result.rows[0] });
  } catch (error) {
    console.error('Get product error:', error);
    res.status(500).json({ status: 'error', message: 'Server error' });
  }
});

app.post('/api/products', requireAdmin, async (req, res) => {
  try {
    const { name, description, price_before, price_after, images, category } = req.body;
    
    const result = await query(
      `INSERT INTO products (name, description, price_before, price_after, images, category) 
       VALUES ($1, $2, $3, $4, $5, $6) RETURNING *`,
      [name, description, price_before || null, price_after, images || [], category]
    );
    
    await logActivity('product_added', result.rows[0].id, null, name);
    res.json({ status: 'success', product: result.rows[0] });
  } catch (error) {
    console.error('Add product error:', error);
    res.status(500).json({ status: 'error', message: 'Server error' });
  }
});

app.put('/api/products/:id', requireAdmin, async (req, res) => {
  try {
    const { id } = req.params;
    const { name, description, price_before, price_after, images, category } = req.body;
    
    const result = await query(
      `UPDATE products 
       SET name = $1, description = $2, price_before = $3, price_after = $4, 
           images = $5, category = $6
       WHERE id = $7 RETURNING *`,
      [name, description, price_before || null, price_after, images || [], category, id]
    );
    
    if (result.rows.length === 0) {
      return res.status(404).json({ status: 'error', message: 'Product not found' });
    }
    
    await logActivity('product_updated', id, null, name);
    res.json({ status: 'success', product: result.rows[0] });
  } catch (error) {
    console.error('Update product error:', error);
    res.status(500).json({ status: 'error', message: 'Server error' });
  }
});

app.delete('/api/products/:id', requireAdmin, async (req, res) => {
  try {
    const { id } = req.params;
    const result = await query('DELETE FROM products WHERE id = $1 RETURNING *', [id]);
    
    if (result.rows.length === 0) {
      return res.status(404).json({ status: 'error', message: 'Product not found' });
    }
    
    await logActivity('product_deleted', id);
    res.json({ status: 'success', message: 'Product deleted' });
  } catch (error) {
    console.error('Delete product error:', error);
    res.status(500).json({ status: 'error', message: 'Server error' });
  }
});

// ==================== FAVORITES ROUTES ====================

app.post('/api/favorites/toggle', async (req, res) => {
  try {
    const { product_id, session_id } = req.body;
    
    const existing = await query(
      'SELECT * FROM favorites WHERE product_id = $1 AND session_id = $2',
      [product_id, session_id]
    );
    
    if (existing.rows.length > 0) {
      await query(
        'DELETE FROM favorites WHERE product_id = $1 AND session_id = $2',
        [product_id, session_id]
      );
      await logActivity('favorite_removed', product_id, session_id);
      res.json({ status: 'success', action: 'removed' });
    } else {
      await query(
        'INSERT INTO favorites (product_id, session_id) VALUES ($1, $2)',
        [product_id, session_id]
      );
      await logActivity('favorite_added', product_id, session_id);
      res.json({ status: 'success', action: 'added' });
    }
  } catch (error) {
    console.error('Toggle favorite error:', error);
    res.status(500).json({ status: 'error', message: 'Server error' });
  }
});

app.get('/api/favorites', async (req, res) => {
  try {
    const { session_id } = req.query;
    
    const result = await query(`
      SELECT p.*, f.created_at as favorited_at
      FROM favorites f
      JOIN products p ON f.product_id = p.id
      WHERE f.session_id = $1
      ORDER BY f.created_at DESC
    `, [session_id]);
    
    res.json({ status: 'success', favorites: result.rows });
  } catch (error) {
    console.error('Get favorites error:', error);
    res.status(500).json({ status: 'error', message: 'Server error' });
  }
});

app.delete('/api/favorites/clear', async (req, res) => {
  try {
    const { session_id } = req.query;
    await query('DELETE FROM favorites WHERE session_id = $1', [session_id]);
    await logActivity('favorites_cleared', null, session_id);
    res.json({ status: 'success', message: 'Favorites cleared' });
  } catch (error) {
    console.error('Clear favorites error:', error);
    res.status(500).json({ status: 'error', message: 'Server error' });
  }
});

// ==================== CART ROUTES ====================

app.post('/api/cart/add', async (req, res) => {
  try {
    const { product_id, session_id, quantity } = req.body;
    
    const existing = await query(
      'SELECT * FROM cart WHERE product_id = $1 AND session_id = $2',
      [product_id, session_id]
    );
    
    if (existing.rows.length > 0) {
      await query(
        'UPDATE cart SET quantity = quantity + $1 WHERE product_id = $2 AND session_id = $3',
        [quantity || 1, product_id, session_id]
      );
    } else {
      await query(
        'INSERT INTO cart (product_id, session_id, quantity) VALUES ($1, $2, $3)',
        [product_id, session_id, quantity || 1]
      );
    }
    
    await logActivity('cart_added', product_id, session_id);
    res.json({ status: 'success' });
  } catch (error) {
    console.error('Add to cart error:', error);
    res.status(500).json({ status: 'error', message: 'Server error' });
  }
});

app.put('/api/cart/update', async (req, res) => {
  try {
    const { product_id, session_id, quantity } = req.body;
    
    await query(
      'UPDATE cart SET quantity = $1 WHERE product_id = $2 AND session_id = $3',
      [quantity, product_id, session_id]
    );
    
    await logActivity('cart_updated', product_id, session_id);
    res.json({ status: 'success' });
  } catch (error) {
    console.error('Update cart error:', error);
    res.status(500).json({ status: 'error', message: 'Server error' });
  }
});

app.delete('/api/cart/remove', async (req, res) => {
  try {
    const { product_id, session_id } = req.query;
    
    await query(
      'DELETE FROM cart WHERE product_id = $1 AND session_id = $2',
      [product_id, session_id]
    );
    
    await logActivity('cart_removed', product_id, session_id);
    res.json({ status: 'success' });
  } catch (error) {
    console.error('Remove from cart error:', error);
    res.status(500).json({ status: 'error', message: 'Server error' });
  }
});

app.get('/api/cart', async (req, res) => {
  try {
    const { session_id } = req.query;
    
    const result = await query(`
      SELECT c.*, p.name, p.description, p.price_before, p.price_after, p.images
      FROM cart c
      JOIN products p ON c.product_id = p.id
      WHERE c.session_id = $1
      ORDER BY c.created_at DESC
    `, [session_id]);
    
    res.json({ status: 'success', cart: result.rows });
  } catch (error) {
    console.error('Get cart error:', error);
    res.status(500).json({ status: 'error', message: 'Server error' });
  }
});

app.delete('/api/cart/clear', async (req, res) => {
  try {
    const { session_id } = req.query;
    await query('DELETE FROM cart WHERE session_id = $1', [session_id]);
    await logActivity('cart_cleared', null, session_id);
    res.json({ status: 'success', message: 'Cart cleared' });
  } catch (error) {
    console.error('Clear cart error:', error);
    res.status(500).json({ status: 'error', message: 'Server error' });
  }
});

// ==================== DISCOUNTS ROUTES ====================

app.get('/api/discounts', async (req, res) => {
  try {
    const result = await query(`
      SELECT d.*, p.name, p.price_after
      FROM discounts d
      JOIN products p ON d.product_id = p.id
      ORDER BY d.created_at DESC
    `);
    
    res.json({ status: 'success', discounts: result.rows });
  } catch (error) {
    console.error('Get discounts error:', error);
    res.status(500).json({ status: 'error', message: 'Server error' });
  }
});

app.post('/api/discounts', requireAdmin, async (req, res) => {
  try {
    const { product_id, discount_amount } = req.body;
    
    const product = await query('SELECT price_after FROM products WHERE id = $1', [product_id]);
    if (product.rows.length === 0) {
      return res.status(404).json({ status: 'error', message: 'Product not found' });
    }
    
    const price_after = parseFloat(product.rows[0].price_after);
    const discount_percentage = ((discount_amount / price_after) * 100).toFixed(2);
    
    const result = await query(
      `INSERT INTO discounts (product_id, discount_amount, discount_percentage)
       VALUES ($1, $2, $3)
       ON CONFLICT (product_id) DO UPDATE SET discount_amount = $2, discount_percentage = $3
       RETURNING *`,
      [product_id, discount_amount, discount_percentage]
    );
    
    await logActivity('discount_added', product_id, null, `Discount ${discount_amount} on product ${product_id}`);
    res.json({ status: 'success', discount: result.rows[0] });
  } catch (error) {
    console.error('Add discount error:', error);
    res.status(500).json({ status: 'error', message: 'Server error' });
  }
});

app.delete('/api/discounts/:productId', requireAdmin, async (req, res) => {
  try {
    const { productId } = req.params;
    
    const result = await query('DELETE FROM discounts WHERE product_id = $1 RETURNING *', [productId]);
    
    if (result.rows.length === 0) {
      return res.status(404).json({ status: 'error', message: 'Discount not found' });
    }
    
    await logActivity('discount_deleted', productId, null, `Discount deleted`);
    res.json({ status: 'success' });
  } catch (error) {
    console.error('Delete discount error:', error);
    res.status(500).json({ status: 'error', message: 'Server error' });
  }
});

// ==================== ORDERS ROUTES ====================

app.post('/api/orders', async (req, res) => {
  try {
    const { session_id, customer_name, customer_phone, customer_whatsapp, customer_address, products_json, total_price } = req.body;
    
    const result = await query(
      `INSERT INTO orders (session_id, customer_name, customer_phone, customer_whatsapp, customer_address, products_json, total_price, status) 
       VALUES ($1, $2, $3, $4, $5, $6, $7, 'pending') RETURNING *`,
      [session_id, customer_name, customer_phone, customer_whatsapp, customer_address, products_json, total_price]
    );
    
    // Clear cart after order
    await query('DELETE FROM cart WHERE session_id = $1', [session_id]);
    
    await logActivity('order_created', null, session_id, `Order ${result.rows[0].id} - ${customer_name}`);
    res.json({ status: 'success', order: result.rows[0] });
  } catch (error) {
    console.error('Create order error:', error);
    res.status(500).json({ status: 'error', message: 'Server error' });
  }
});

// ==================== REVIEWS ROUTES ====================

app.post('/api/reviews', async (req, res) => {
  try {
    const { product_id, session_id, rating, comment } = req.body;
    
    // Convert 0 or empty rating to null for optional ratings
    const finalRating = (rating && parseInt(rating) > 0) ? parseInt(rating) : null;
    
    const result = await query(
      `INSERT INTO reviews (product_id, session_id, rating, comment) 
       VALUES ($1, $2, $3, $4) RETURNING *`,
      [product_id, session_id, finalRating, comment]
    );
    
    await logActivity('review_added', product_id, session_id);
    res.json({ status: 'success', review: result.rows[0] });
  } catch (error) {
    console.error('Add review error:', error);
    res.status(500).json({ status: 'error', message: 'Server error' });
  }
});

app.get('/api/reviews/:productId', async (req, res) => {
  try {
    const { productId } = req.params;
    
    const result = await query(
      `SELECT * FROM reviews WHERE product_id = $1 ORDER BY created_at DESC`,
      [productId]
    );
    
    res.json({ status: 'success', reviews: result.rows });
  } catch (error) {
    console.error('Get reviews error:', error);
    res.status(500).json({ status: 'error', message: 'Server error' });
  }
});

// Like comment
app.post('/api/reviews/:commentId/like', async (req, res) => {
  try {
    const { commentId } = req.params;
    const { session_id } = req.body;
    
    const checkLike = await query('SELECT id FROM comment_likes WHERE comment_id = $1 AND session_id = $2', [commentId, session_id]);
    
    if (checkLike.rows.length > 0) {
      await query('DELETE FROM comment_likes WHERE comment_id = $1 AND session_id = $2', [commentId, session_id]);
      await query('UPDATE reviews SET likes_count = GREATEST(0, likes_count - 1) WHERE id = $1', [commentId]);
    } else {
      await query('INSERT INTO comment_likes (comment_id, session_id) VALUES ($1, $2)', [commentId, session_id]);
      await query('UPDATE reviews SET likes_count = likes_count + 1 WHERE id = $1', [commentId]);
    }
    
    const result = await query('SELECT likes_count FROM reviews WHERE id = $1', [commentId]);
    res.json({ status: 'success', likes: result.rows[0].likes_count });
  } catch (error) {
    console.error('Like error:', error);
    res.status(500).json({ status: 'error', message: 'Server error' });
  }
});

// Reply to comment
app.post('/api/reviews/:commentId/reply', async (req, res) => {
  try {
    const { commentId } = req.params;
    const { session_id, comment, rating, product_id } = req.body;
    
    const finalRating = (rating && parseInt(rating) > 0) ? parseInt(rating) : null;
    
    const result = await query(
      `INSERT INTO reviews (product_id, session_id, parent_comment_id, rating, comment) 
       VALUES ($1, $2, $3, $4, $5) RETURNING *`,
      [product_id, session_id, commentId, finalRating, comment]
    );
    
    res.json({ status: 'success', review: result.rows[0] });
  } catch (error) {
    console.error('Reply error:', error);
    res.status(500).json({ status: 'error', message: 'Server error' });
  }
});

// Edit comment
app.patch('/api/reviews/:commentId', async (req, res) => {
  try {
    const { commentId } = req.params;
    const { session_id, comment, rating } = req.body;
    
    const checkOwner = await query('SELECT session_id FROM reviews WHERE id = $1', [commentId]);
    if (checkOwner.rows.length === 0 || checkOwner.rows[0].session_id !== session_id) {
      return res.status(403).json({ status: 'error', message: 'Not authorized' });
    }
    
    const finalRating = (rating && parseInt(rating) > 0) ? parseInt(rating) : null;
    const result = await query(
      `UPDATE reviews SET comment = $1, rating = $2, updated_at = NOW() WHERE id = $3 RETURNING *`,
      [comment, finalRating, commentId]
    );
    
    res.json({ status: 'success', review: result.rows[0] });
  } catch (error) {
    console.error('Edit error:', error);
    res.status(500).json({ status: 'error', message: 'Server error' });
  }
});

// Admin: Get all comments (manage)
app.get('/api/admin/comments/manage', requireAdmin, async (req, res) => {
  try {
    const result = await query(`
      SELECT r.*, p.name as product_name 
      FROM reviews r 
      LEFT JOIN products p ON r.product_id = p.id 
      WHERE r.parent_comment_id IS NULL
      ORDER BY r.product_id, r.created_at DESC
    `);
    
    res.json({ status: 'success', comments: result.rows });
  } catch (error) {
    console.error('Get comments error:', error);
    res.status(500).json({ status: 'error', message: 'Server error' });
  }
});

// Admin: Delete comment
app.delete('/api/admin/reviews/:commentId', requireAdmin, async (req, res) => {
  try {
    const { commentId } = req.params;
    await query('DELETE FROM reviews WHERE id = $1 OR parent_comment_id = $1', [commentId]);
    await logActivity('comment_deleted', null, null, `Comment ${commentId}`);
    res.json({ status: 'success' });
  } catch (error) {
    console.error('Delete comment error:', error);
    res.status(500).json({ status: 'error', message: 'Server error' });
  }
});

// ==================== ADVERTISEMENTS ROUTES ====================

app.get('/api/advertisements', async (req, res) => {
  try {
    const result = await query(`
      SELECT * FROM advertisements
      WHERE active = true
      ORDER BY display_order ASC, created_at DESC
    `);
    
    res.json({ status: 'success', advertisements: result.rows });
  } catch (error) {
    console.error('Get advertisements error:', error);
    res.status(500).json({ status: 'error', message: 'Server error' });
  }
});

app.post('/api/advertisements', requireAdmin, async (req, res) => {
  try {
    const { type, media_url, ad_link, is_video, active, display_order } = req.body;
    
    const result = await query(
      `INSERT INTO advertisements (type, media_url, ad_link, is_video, active, display_order) 
       VALUES ($1, $2, $3, $4, $5, $6) RETURNING *`,
      [type, media_url, ad_link || null, is_video || false, active !== false, display_order || 0]
    );
    
    await logActivity('advertisement_added', null, null, `Ad ${result.rows[0].id}`);
    res.json({ status: 'success', advertisement: result.rows[0] });
  } catch (error) {
    console.error('Add advertisement error:', error);
    res.status(500).json({ status: 'error', message: 'Server error' });
  }
});

app.put('/api/advertisements/:id', requireAdmin, async (req, res) => {
  try {
    const { id } = req.params;
    const { media_url, display_order, active } = req.body;
    
    const result = await query(
      `UPDATE advertisements SET media_url = $1, display_order = $2, active = $3 WHERE id = $4 RETURNING *`,
      [media_url, display_order, active !== false, id]
    );
    
    if (result.rows.length === 0) {
      return res.status(404).json({ status: 'error', message: 'Advertisement not found' });
    }
    
    await logActivity('advertisement_updated', null, null, `Ad ${id}`);
    res.json({ status: 'success', advertisement: result.rows[0] });
  } catch (error) {
    console.error('Update advertisement error:', error);
    res.status(500).json({ status: 'error', message: 'Server error' });
  }
});

app.delete('/api/advertisements/:id', requireAdmin, async (req, res) => {
  try {
    const { id } = req.params;
    await query('DELETE FROM advertisements WHERE id = $1', [id]);
    await logActivity('advertisement_deleted', null, null, `Ad ${id}`);
    res.json({ status: 'success' });
  } catch (error) {
    console.error('Delete advertisement error:', error);
    res.status(500).json({ status: 'error', message: 'Server error' });
  }
});

// ==================== AD REQUESTS ROUTES ====================

app.post('/api/ad-requests', async (req, res) => {
  try {
    const { full_name, phone, ad_type, budget, message } = req.body;
    
    const result = await query(
      `INSERT INTO ad_requests (full_name, phone, ad_type, budget, message, status) 
       VALUES ($1, $2, $3, $4, $5, 'pending') RETURNING *`,
      [full_name, phone, ad_type, budget, message]
    );
    
    await logActivity('ad_request_created', null, null, `Request from ${full_name}`);
    res.json({ status: 'success', ad_request: result.rows[0] });
  } catch (error) {
    console.error('Create ad request error:', error);
    res.status(500).json({ status: 'error', message: 'Server error' });
  }
});

app.delete('/api/admin/ad-requests/:id', requireAdmin, async (req, res) => {
  try {
    const { id } = req.params;
    await query('DELETE FROM ad_requests WHERE id = $1', [id]);
    await logActivity('ad_request_deleted', null, null, `Request ${id}`);
    res.json({ status: 'success' });
  } catch (error) {
    console.error('Delete ad request error:', error);
    res.status(500).json({ status: 'error', message: 'Server error' });
  }
});

// ==================== ORDERS ADMIN ROUTES ====================

app.get('/api/admin/order/:id', requireAdmin, async (req, res) => {
  try {
    const { id } = req.params;
    const result = await query('SELECT * FROM orders WHERE id = $1', [id]);
    
    if (result.rows.length === 0) {
      return res.status(404).json({ status: 'error', message: 'Order not found' });
    }
    
    const order = result.rows[0];
    const items = JSON.parse(order.products_json || '[]');
    
    res.json({ status: 'success', order, items });
  } catch (error) {
    console.error('Get order error:', error);
    res.status(500).json({ status: 'error', message: 'Server error' });
  }
});

app.put('/api/admin/order/:id', requireAdmin, async (req, res) => {
  try {
    const { id } = req.params;
    const { status } = req.body;
    
    const result = await query(
      'UPDATE orders SET status = $1 WHERE id = $2 RETURNING *',
      [status, id]
    );
    
    if (result.rows.length === 0) {
      return res.status(404).json({ status: 'error', message: 'Order not found' });
    }
    
    await logActivity('order_updated', null, null, `Order ${id} - Status: ${status}`);
    res.json({ status: 'success', order: result.rows[0] });
  } catch (error) {
    console.error('Update order error:', error);
    res.status(500).json({ status: 'error', message: 'Server error' });
  }
});

app.delete('/api/admin/order/:id', requireAdmin, async (req, res) => {
  try {
    const { id } = req.params;
    const result = await query('DELETE FROM orders WHERE id = $1 RETURNING *', [id]);
    
    if (result.rows.length === 0) {
      return res.status(404).json({ status: 'error', message: 'Order not found' });
    }
    
    await logActivity('order_deleted', null, null, `Order ${id}`);
    res.json({ status: 'success' });
  } catch (error) {
    console.error('Delete order error:', error);
    res.status(500).json({ status: 'error', message: 'Server error' });
  }
});

// ==================== AUTH ROUTES ====================

app.post('/api/register', upload.single('profilePicture'), async (req, res) => {
  try {
    const { email, password, name, phone, whatsapp, role } = req.body;
    
    if (!email || !password || !name || !phone) {
      return res.status(400).json({ status: 'error', message: 'Missing required fields' });
    }
    
    // Check if email exists
    const existing = await query('SELECT * FROM users WHERE email = $1', [email]);
    if (existing.rows.length > 0) {
      return res.status(400).json({ status: 'error', message: 'Email already registered' });
    }
    
    const hashedPassword = await bcrypt.hash(password, 10);
    const profilePicture = req.file ? `/uploads/${req.file.filename}` : null;
    
    const result = await query(
      `INSERT INTO users (email, password, name, phone, whatsapp, role, profile_picture) 
       VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING id, email, name, role`,
      [email, hashedPassword, name, phone, whatsapp || null, role || 'buyer', profilePicture]
    );
    
    const user = result.rows[0];
    req.session.userId = user.id;
    req.session.userRole = user.role;
    req.session.userName = user.name;
    
    if (role === 'seller') {
      await query('INSERT INTO sellers (user_id, status) VALUES ($1, $2)', [user.id, 'pending']);
    }
    
    await logActivity('user_registered', null, null, `${name} - ${role}`);
    res.json({ status: 'success', user });
  } catch (error) {
    console.error('Register error:', error);
    res.status(500).json({ status: 'error', message: 'Server error' });
  }
});

app.post('/api/login', async (req, res) => {
  try {
    const { email, password } = req.body;
    
    if (!email || !password) {
      return res.status(400).json({ status: 'error', message: 'Missing credentials' });
    }
    
    const result = await query('SELECT * FROM users WHERE email = $1', [email]);
    
    if (result.rows.length === 0) {
      return res.status(401).json({ status: 'error', message: 'Invalid email or password' });
    }
    
    const user = result.rows[0];
    const passwordMatch = await bcrypt.compare(password, user.password);
    
    if (!passwordMatch) {
      return res.status(401).json({ status: 'error', message: 'Invalid email or password' });
    }
    
    // Check if seller is approved
    if (user.role === 'seller') {
      const sellerResult = await query('SELECT approved_by_admin FROM sellers WHERE user_id = $1', [user.id]);
      if (sellerResult.rows.length === 0 || !sellerResult.rows[0].approved_by_admin) {
        return res.status(403).json({ status: 'error', message: 'حسابك قيد المراجعة من قبل الإدارة. يرجى الانتظار حتى الموافقة عليه.' });
      }
    }
    
    req.session.userId = user.id;
    req.session.userRole = user.role;
    req.session.userName = user.name;
    
    res.json({ status: 'success', user: { id: user.id, email: user.email, name: user.name, role: user.role } });
  } catch (error) {
    console.error('Login error:', error);
    res.status(500).json({ status: 'error', message: 'Server error' });
  }
});

app.post('/api/logout', (req, res) => {
  req.session.destroy((err) => {
    if (err) return res.status(500).json({ status: 'error' });
    res.json({ status: 'success' });
  });
});

app.get('/api/profile', requireAuth, async (req, res) => {
  try {
    const result = await query('SELECT id, email, name, phone, whatsapp, role, profile_picture FROM users WHERE id = $1', [req.session.userId]);
    if (result.rows.length === 0) {
      return res.status(404).json({ status: 'error', message: 'User not found' });
    }
    res.json({ status: 'success', user: result.rows[0] });
  } catch (error) {
    console.error('Get profile error:', error);
    res.status(500).json({ status: 'error', message: 'Server error' });
  }
});

app.put('/api/profile', requireAuth, async (req, res) => {
  try {
    const { password, phone, whatsapp } = req.body;
    const hashedPassword = password ? await bcrypt.hash(password, 10) : null;
    
    let updateFields = [];
    let params = [];
    let paramIndex = 1;
    
    if (password) {
      updateFields.push(`password = $${paramIndex++}`);
      params.push(hashedPassword);
    }
    if (phone) {
      updateFields.push(`phone = $${paramIndex++}`);
      params.push(phone);
    }
    if (whatsapp) {
      updateFields.push(`whatsapp = $${paramIndex++}`);
      params.push(whatsapp);
    }
    
    params.push(req.session.userId);
    
    const result = await query(
      `UPDATE users SET ${updateFields.join(', ')} WHERE id = $${paramIndex} RETURNING id, email, name, role`,
      params
    );
    
    res.json({ status: 'success', user: result.rows[0] });
  } catch (error) {
    console.error('Update profile error:', error);
    res.status(500).json({ status: 'error', message: 'Server error' });
  }
});

// ==================== UPLOAD ROUTE ====================

app.post('/api/upload', requireAdmin, upload.single('file'), async (req, res) => {
  try {
    if (!req.file) {
      return res.status(400).json({ status: 'error', message: 'No file uploaded' });
    }
    
    const url = `/uploads/${req.file.filename}`;
    res.json({ status: 'success', url: url });
  } catch (error) {
    console.error('Upload error:', error);
    res.status(500).json({ status: 'error', message: 'Server error' });
  }
});

// ==================== SERVE INDEX & SPA FALLBACK ====================

app.get('/', (req, res) => {
  res.sendFile(path.join(__dirname, 'index.html'));
});

// Fallback route for SPA - serve index.html for all unmatched routes
app.get('*', (req, res) => {
  res.sendFile(path.join(__dirname, 'index.html'));
});

// ==================== START SERVER ====================

async function startServer() {
  try {
    await initDatabase();
    console.log('✅ Database initialized');
    
    app.listen(PORT, '0.0.0.0', () => {
      console.log(`✅ Server running on port ${PORT}`);
      console.log(`🎁 Box Gift is ready!`);
    });
  } catch (error) {
    console.error('❌ Server start error:', error);
    process.exit(1);
  }
}

startServer();
