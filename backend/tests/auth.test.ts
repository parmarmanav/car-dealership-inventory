import request from 'supertest';
import app from '../src/app';
import prisma from '../src/db';

describe('Auth Endpoints', () => {
  beforeEach(async () => {
    // Clear users before each test
    await prisma.user.deleteMany();
  });

  afterAll(async () => {
    // Disconnect prisma client
    await prisma.$disconnect();
  });

  describe('POST /api/auth/register', () => {
    it('should register a new user successfully', async () => {
      const res = await request(app)
        .post('/api/auth/register')
        .send({
          username: 'testuser',
          password: 'password123',
        });

      expect(res.status).toBe(201);
      expect(res.body).toHaveProperty('message', 'User registered successfully');
      expect(res.body.user).toHaveProperty('username', 'testuser');
      expect(res.body.user).toHaveProperty('role', 'USER');
      expect(res.body.user).not.toHaveProperty('password');
    });

    it('should fail registration if username is already taken', async () => {
      // First registration
      await request(app)
        .post('/api/auth/register')
        .send({
          username: 'testuser',
          password: 'password123',
        });

      // Duplicate registration
      const res = await request(app)
        .post('/api/auth/register')
        .send({
          username: 'testuser',
          password: 'anotherpassword',
        });

      expect(res.status).toBe(400);
      expect(res.body).toHaveProperty('error', 'Username is already taken');
    });

    it('should fail registration if username or password is missing', async () => {
      const res = await request(app)
        .post('/api/auth/register')
        .send({
          username: '',
          password: 'password123',
        });

      expect(res.status).toBe(400);
      expect(res.body).toHaveProperty('error', 'Username and password are required');
    });
  });

  describe('POST /api/auth/login', () => {
    beforeEach(async () => {
      // Register a user to log in with
      await request(app)
        .post('/api/auth/register')
        .send({
          username: 'loginuser',
          password: 'password123',
        });
    });

    it('should login successfully with correct credentials', async () => {
      const res = await request(app)
        .post('/api/auth/login')
        .send({
          username: 'loginuser',
          password: 'password123',
        });

      expect(res.status).toBe(200);
      expect(res.body).toHaveProperty('token');
      expect(res.body.user).toHaveProperty('username', 'loginuser');
      expect(res.body.user).toHaveProperty('role', 'USER');
    });

    it('should fail login with incorrect password', async () => {
      const res = await request(app)
        .post('/api/auth/login')
        .send({
          username: 'loginuser',
          password: 'wrongpassword',
        });

      expect(res.status).toBe(401);
      expect(res.body).toHaveProperty('error', 'Invalid username or password');
    });

    it('should fail login with non-existent username', async () => {
      const res = await request(app)
        .post('/api/auth/login')
        .send({
          username: 'nonexistent',
          password: 'password123',
        });

      expect(res.status).toBe(401);
      expect(res.body).toHaveProperty('error', 'Invalid username or password');
    });
  });
});
