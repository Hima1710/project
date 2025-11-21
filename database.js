import pg from 'pg';
import bcrypt from 'bcryptjs';
import dotenv from 'dotenv';

dotenv.config();

const { Pool } = pg;

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.NODE_ENV === 'production' ? { rejectUnauthorized: false } : false
});

export async function initDatabase() {
  const client = await pool.connect();
  
  try {
    await client.query('BEGIN');

    // Admin table
    await client.query(`
      CREATE TABLE IF NOT EXISTS admin (
        id SERIAL PRIMARY KEY,
        username VARCHAR(300) UNIQUE NOT NULL,
        password VARCHAR(300) NOT NULL,
        created_at TIMESTAMP DEFAULT NOW()
      )
    `);

    // Products table
    await client.query(`
      CREATE TABLE IF NOT EXISTS products (
        id SERIAL PRIMARY KEY,
        name VARCHAR(500) NOT NULL,
        description TEXT,
        price_before DECIMAL(10,2),
        price_after DECIMAL(10,2) NOT NULL,
        images TEXT[] DEFAULT '{}',
        category VARCHAR(200),
        views INTEGER DEFAULT 0,
        created_at TIMESTAMP DEFAULT NOW()
      )
    `);

    // Favorites table
    await client.query(`
      CREATE TABLE IF NOT EXISTS favorites (
        id SERIAL PRIMARY KEY,
        product_id INTEGER REFERENCES products(id) ON DELETE CASCADE,
        session_id VARCHAR(300) NOT NULL,
        created_at TIMESTAMP DEFAULT NOW(),
        UNIQUE(product_id, session_id)
      )
    `);

    // Cart table
    await client.query(`
      CREATE TABLE IF NOT EXISTS cart (
        id SERIAL PRIMARY KEY,
        product_id INTEGER REFERENCES products(id) ON DELETE CASCADE,
        quantity INTEGER DEFAULT 1,
        session_id VARCHAR(300) NOT NULL,
        created_at TIMESTAMP DEFAULT NOW(),
        UNIQUE(product_id, session_id)
      )
    `);

    // Orders table
    await client.query(`
      CREATE TABLE IF NOT EXISTS orders (
        id SERIAL PRIMARY KEY,
        session_id VARCHAR(300) NOT NULL,
        customer_name VARCHAR(300) NOT NULL,
        customer_phone VARCHAR(100) NOT NULL,
        customer_whatsapp VARCHAR(100) NOT NULL,
        customer_address TEXT NOT NULL,
        products_json TEXT NOT NULL,
        total_price DECIMAL(10,2) NOT NULL,
        status VARCHAR(50) DEFAULT 'pending',
        created_at TIMESTAMP DEFAULT NOW()
      )
    `);

    // Reviews table
    await client.query(`
      CREATE TABLE IF NOT EXISTS reviews (
        id SERIAL PRIMARY KEY,
        product_id INTEGER REFERENCES products(id) ON DELETE CASCADE,
        session_id VARCHAR(300) NOT NULL,
        parent_comment_id INTEGER REFERENCES reviews(id) ON DELETE CASCADE,
        rating INTEGER CHECK (rating IS NULL OR (rating >= 1 AND rating <= 5)),
        comment TEXT,
        likes_count INTEGER DEFAULT 0,
        updated_at TIMESTAMP DEFAULT NOW(),
        created_at TIMESTAMP DEFAULT NOW()
      )
    `);

    // Comment likes table
    await client.query(`
      CREATE TABLE IF NOT EXISTS comment_likes (
        id SERIAL PRIMARY KEY,
        comment_id INTEGER REFERENCES reviews(id) ON DELETE CASCADE,
        session_id VARCHAR(300) NOT NULL,
        created_at TIMESTAMP DEFAULT NOW(),
        UNIQUE(comment_id, session_id)
      )
    `);

    // Advertisements table
    await client.query(`
      CREATE TABLE IF NOT EXISTS advertisements (
        id SERIAL PRIMARY KEY,
        type VARCHAR(50) NOT NULL,
        media_url TEXT NOT NULL,
        ad_link TEXT,
        is_video BOOLEAN DEFAULT false,
        active BOOLEAN DEFAULT true,
        display_order INTEGER DEFAULT 0,
        created_at TIMESTAMP DEFAULT NOW()
      )
    `);

    // Advertisement requests table
    await client.query(`
      CREATE TABLE IF NOT EXISTS ad_requests (
        id SERIAL PRIMARY KEY,
        full_name VARCHAR(300) NOT NULL,
        phone VARCHAR(100) NOT NULL,
        ad_type VARCHAR(200) NOT NULL,
        budget VARCHAR(200),
        message TEXT,
        status VARCHAR(50) DEFAULT 'pending',
        created_at TIMESTAMP DEFAULT NOW()
      )
    `);

    // Discounts table
    await client.query(`
      CREATE TABLE IF NOT EXISTS discounts (
        id SERIAL PRIMARY KEY,
        product_id INTEGER UNIQUE REFERENCES products(id) ON DELETE CASCADE,
        discount_amount DECIMAL(10,2) NOT NULL,
        discount_percentage DECIMAL(5,2) NOT NULL,
        created_at TIMESTAMP DEFAULT NOW()
      )
    `);

    // Users table
    await client.query(`
      CREATE TABLE IF NOT EXISTS users (
        id SERIAL PRIMARY KEY,
        email VARCHAR(300) UNIQUE NOT NULL,
        password VARCHAR(300) NOT NULL,
        name VARCHAR(300) NOT NULL,
        phone VARCHAR(20) NOT NULL,
        whatsapp VARCHAR(20),
        role VARCHAR(50) DEFAULT 'buyer',
        profile_picture TEXT,
        created_at TIMESTAMP DEFAULT NOW()
      )
    `);

    // Sellers table
    await client.query(`
      CREATE TABLE IF NOT EXISTS sellers (
        id SERIAL PRIMARY KEY,
        user_id INTEGER UNIQUE REFERENCES users(id) ON DELETE CASCADE,
        status VARCHAR(50) DEFAULT 'pending',
        payment_proof TEXT,
        approved_by_admin BOOLEAN DEFAULT false,
        approved_at TIMESTAMP,
        created_at TIMESTAMP DEFAULT NOW()
      )
    `);

    // Logs table
    await client.query(`
      CREATE TABLE IF NOT EXISTS logs (
        id SERIAL PRIMARY KEY,
        action VARCHAR(300) NOT NULL,
        product_id INTEGER,
        session_id VARCHAR(300),
        details TEXT,
        created_at TIMESTAMP DEFAULT NOW()
      )
    `);

    // Create default admin if not exists
    const adminCheck = await client.query('SELECT COUNT(*) FROM admin');
    if (parseInt(adminCheck.rows[0].count) === 0) {
      const hashedPassword = await bcrypt.hash('R9!kA7#pZ3qT@82mF', 10);
      await client.query(
        'INSERT INTO admin (username, password) VALUES ($1, $2)',
        ['admin.panel.secure@system.app', hashedPassword]
      );
      console.log('✅ Default admin created');
      console.log('   Email: admin.panel.secure@system.app');
      console.log('   Password: R9!kA7#pZ3qT@82mF');
    }

    await client.query('COMMIT');
    console.log('✅ Database initialized successfully');
  } catch (error) {
    await client.query('ROLLBACK');
    console.error('❌ Database initialization error:', error);
    throw error;
  } finally {
    client.release();
  }
}

export async function query(text, params) {
  const start = Date.now();
  try {
    const res = await pool.query(text, params);
    const duration = Date.now() - start;
    return res;
  } catch (error) {
    console.error('Database query error:', error);
    throw error;
  }
}

export { pool };
