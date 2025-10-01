require('dotenv').config();

const fs = require('fs');
const path = require('path');
const express = require('express');
const ejs = require('ejs');
const bodyParser = require('body-parser');
const cookieParser = require('cookie-parser');
const mysql = require('mysql');  // Switch to mysql2 for better performance (optional: npm install mysql2)
const multer = require('multer');
const cors = require('cors');
const passport = require('passport');
const session = require('express-session');
const bcrypt = require('bcrypt');
const { body, validationResult } = require('express-validator');
const nodemailer = require('nodemailer');
const validator = require('validator');
const LocalStrategy = require('passport-local').Strategy;
const mime = require('mime-types');  // NEW: For dynamic Content-Type (npm install mime-types)

const newapp2 = express();
newapp2.use(cors());
newapp2.use(express.json());
newapp2.use(express.urlencoded({ extended: true }));

// Middleware for handling file uploads
const storage = multer.diskStorage({
    destination: (req, file, cb) => {
        const dir = 'uploads/';
        if (!fs.existsSync(dir)) {
            fs.mkdirSync(dir);
        }
        cb(null, dir);
    },
    filename: (req, file, cb) => {
        cb(null, Date.now() + path.extname(file.originalname)); // Append timestamp to filename
    }
});
const upload = multer({ storage: storage });

// Set up session middleware
newapp2.use(session({
    secret: process.env.SESSION_SECRET,
    resave: false,
    saveUninitialized: true
}));

// Initialize Passport.js
newapp2.use(passport.initialize());
newapp2.use(passport.session());

// Database connection
const connection = mysql.createConnection({
  host: process.env.DB_HOST || 'localhost',
  database: process.env.DB_NAME || 'your_db_name',  // Fallbacks for testing
  user: process.env.DB_USER || 'root',
  password: process.env.DB_PASSWORD || '',
  multipleStatements: true,  // Allows multiple queries (careful with SQL injection)
  port: process.env.DB_PORT || 3306,  // Default MySQL port
  // FIXED typeCast: Handles BLOBs as Buffers, but passwords as strings
  typeCast: function (field, next) {
 
    // Passwords/emails (VARCHAR/TEXT): Force string
    if (field.type === 'VAR_STRING' || field.type === 'STRING' || field.type === 'TEXT') {
      const str = field.string();
      return str !== null ? str : '';  // Handle null as empty string
    }
    return next();
  },
  charset: 'utf8mb4',  // UTF8 for text (avoids Buffer for passwords)
  timezone: '+00:00',  // Consistent timestamps
  acquireTimeout: 60000,  // Connection timeout
  timeout: 60000,  // Query timeout
  supportBigNumbers: true,  // For large IDs/BLOB sizes
  bigNumberStrings: true   // Return big nums as strings (prevents overflow)
});

// Connect to the database - IMPROVED ERROR HANDLING
connection.connect((error) => {
  if (error) {
      console.error('Database connection error:', error.code, error.message);
      console.error('Check .env vars: DB_HOST, DB_NAME, etc.');
      process.exit(1);  // Exit server if DB fails (prevents running without DB)
  } else {
      console.log('Database Connected! (using mysql2)');
      // Optional: Log connection details (remove in production)
      console.log('Connected to:', process.env.DB_NAME || 'default DB');
  }
});

// Graceful disconnect on app exit (optional)
process.on('SIGINT', () => {
  connection.end(() => {
      console.log('Database connection closed');
      process.exit(0);
  });
});

// Configure your mail transporter
const transporter = nodemailer.createTransport({
    service: 'gmail',
    auth: {
        user: process.env.EMAIL_USER,
        pass: process.env.EMAIL_PASS
    }
});

// Passport local strategy for login
passport.use(new LocalStrategy({ usernameField: 'email' }, (email, password, done) => {
    connection.query('SELECT * FROM signin WHERE email = ?', [email], (err, results) => {
        if (err) return done(err);
        if (results.length === 0) {
            return done(null, false, { message: 'Incorrect email.' });
        }
        const user = results[0];
        if (!bcrypt.compareSync(password, user.password)) {
            return done(null, false, { message: 'Incorrect password.' });
        }
        return done(null, user);
    });
}));

// Serialize user into the session
passport.serializeUser ((user, done) => {
    done(null, user.id);
});

// Deserialize user from the session
passport.deserializeUser ((id, done) => {
    connection.query('SELECT * FROM signin WHERE id = ?', [id], (err, results) => {
        if (err) return done(err);
        if (results.length === 0) return done(null, false);
        done(null, results[0]);
    });
});

// Authentication middleware
function ensureAuthenticated(req, res, next) {
    if (req.isAuthenticated()) {
        return next();
    }
    res.redirect('/login');
}

function ensureAuthenticatedMedia(req, res, next) {
    if (req.isAuthenticated()) {
        return next();
    }
    res.status(401).json({ error: 'Unauthorized access to media. Please log in.' });
}
// Set views file and static folders
newapp2.set('views', path.join(__dirname, 'views'));
newapp2.use('/img', express.static(path.join(__dirname, 'public', 'img')));
newapp2.use('/css', express.static(path.join(__dirname, 'public', 'css')));
newapp2.use('/plugins', express.static(path.join(__dirname, 'public', 'plugins')));
newapp2.use('/dist', express.static(path.join(__dirname, 'public', 'dist')));
newapp2.use('/js', express.static(path.join(__dirname, 'public', 'js')));
newapp2.use('/data', express.static(path.join(__dirname, 'public', 'data')));
newapp2.use('/uploads', express.static(path.join(__dirname, 'uploads')));

// Set view engine
newapp2.set('view engine', 'ejs');

// Body parser middleware
newapp2.use(bodyParser.json({ limit: '50mb' }));
newapp2.use(bodyParser.urlencoded({ limit: '50mb', extended: true, parameterLimit: 1000000 }));

// Routes

newapp2.get('/', (req, res) => {
    res.render('index');
});

// Login pages
newapp2.get('/login', (req, res) => {
    res.render('login');
});

newapp2.get('/admin-login', (req, res) => {
    res.render('admin-login');
});

// Signup route
newapp2.post('/signin', (req, res) => {
    const { firstName, middleName, lastName, email, phone, password, confirmPassword, role } = req.body;

    // Password validation
    if (password !== confirmPassword) {
        return res.status(400).render('invalid-password', {
            error: 'Password and confirm password do not match'
        });
    }

    if (password.length < 8) {
        return res.status(400).render('invalid-password', {
            error: 'Password must be at least 8 characters long'
        });
    }

    // Email validation
    if (!validator.isEmail(email)) {
        return res.status(400).render('invalid-email', {
            error: 'Please provide a valid email address'
        });
    }

    const checkEmailQuery = 'SELECT COUNT(*) AS count FROM signin WHERE email = ?';
    connection.query(checkEmailQuery, [email], (err, results) => {
        if (err) {
            console.error(err.message);
            return res.status(500).send('Server error');
        }

        if (results[0].count > 0) {
            return res.render('invalid-email.ejs', {
                error: 'This email is already registered'
            });
        }

        // Hash password
        const hashedPassword = bcrypt.hashSync(password, 10);

        const sqlInsert = `INSERT INTO signin (firstName, middleName, lastName, email, phone, password, role) VALUES (?, ?, ?, ?, ?, ?, ?)`;
        connection.query(sqlInsert, [firstName, middleName, lastName, email, phone, hashedPassword, role], (err) => {
            if (err) {
                console.error(err.message);
                return res.status(500).send('Server error');
            }

            // Send welcome email
            const mailOptions = {
                from: process.env.EMAIL_USER,
                to: email,
                subject: 'Mudrazat online class',
                html: `
                    <h1>Welcome to mudrazat online class</h1>
                    <p>Dear ${firstName} ${lastName},</p>
                    <p>Thank you for creating an account with mudrazat online class. We're excited to help start your new academy career</p>
                    <p>If you have any questions, don't hesitate to contact our support team.</p>
                    <p>Best regards,<br>The Iba Real Estate Team</p>
                `
            };

            transporter.sendMail(mailOptions, (error, info) => {
                if (error) {
                    console.error('Error sending email:', error);
                } else {
                    console.log('Email sent:', info.response);
                }
            });
            console.log('User  registered successfully');

            if (role === 'Admin') {
                return res.render('admin', {
                    firstname: firstName,
                    lastname: lastName,
                    email: email,
                    isAdmin: true
                });
            } else {
                return res.render('student', {
                    firstname: firstName,
                    lastname: lastName,
                    email: email,
                    isAdmin: false
                });
            }
        });
    });
});

newapp2.post('/dashboard', passport.authenticate('local', {
    failureRedirect: '/login',
    failureFlash: false
}), (req, res) => {
    const userEmail = req.user.email;

    const userQuery = `SELECT id, firstName, middleName, lastName, email, phone, role FROM signin WHERE email = ? LIMIT 1`;

    connection.query(userQuery, [userEmail], (err, userResults) => {
        if (err) {
            console.error('Error fetching user data:', err);
            return res.status(500).send('Database query error.');
        }

        if (userResults.length === 0) {
            return res.redirect('/login');
        }

        const user = userResults[0];

        const countsQuery = `
            SELECT 
                (SELECT COUNT(*) FROM signin WHERE role = 'student') AS studentCount,
                (SELECT COUNT(*) FROM signin WHERE role = 'Admin') AS adminCount,
                (SELECT COUNT(*) FROM courses) AS courseCount
        `;

        connection.query(countsQuery, (err, countResults) => {
            if (err) {
                console.error('Error fetching counts:', err);
                return res.status(500).send('Database query error.');
            }

            const counts = countResults[0];

            // Query to get the last 4 courses
            const lastCoursesQuery = `
                SELECT id, title, description ,teacher_full_name ,created_at
                FROM courses 
                ORDER BY id DESC 
                LIMIT 4
            `;

            connection.query(lastCoursesQuery, (err, lastCourses) => {
                if (err) {
                    console.error('Error fetching last courses:', err);
                    return res.status(500).send('Database query error.');
                }

                // Query to get the most recent single pending course
                const lastPendingCourseQuery = `
                    SELECT id, title, description ,teacher_full_name ,created_at
                    FROM pending_course 
                    ORDER BY id DESC 
                    LIMIT 1
                `;

                connection.query(lastPendingCourseQuery, (err, lastPendingCourseResults) => {
                    if (err) {
                        console.error('Error fetching last pending course:', err);
                        return res.status(500).send('Database query error.');
                    }

                    // lastPendingCourse will be either an object or null if no pending course exists
                    const lastPendingCourse = lastPendingCourseResults.length > 0 ? lastPendingCourseResults[0] : null;

                      // Query to get the last student record from signin table
                      const lastStudentQuery = `
                      SELECT id, firstName, middleName, lastName, email, phone 
                      FROM signin 
                      WHERE role = 'student' 
                      ORDER BY id DESC 
                      LIMIT 1
                  `;

                  connection.query(lastStudentQuery, (err, lastStudentResults) => {
                      if (err) {
                          console.error('Error fetching last student:', err);
                          return res.status(500).send('Database query error.');
                      }

                      const lastStudent = lastStudentResults.length > 0 ? lastStudentResults[0] : null;

                    if (user.role === 'Admin') {
                        req.session.isAdmin = true;
                        return res.render('admin', {
                            firstname: user.firstName,
                            lastname: user.lastName,
                            email: user.email,
                            isAdmin: true,
                            studentRowCount: counts.studentCount,
                            staffRowCount: counts.adminCount,
                            course: counts.courseCount,
                            lastCourses: lastCourses,
                            lastPendingCourse: lastPendingCourse,
                            lastStudent:lastStudent
                        });
                    } else {
                        req.session.isAdmin = false;
                        return res.render('student', {
                            firstname: user.firstName,
                            lastname: user.lastName,
                            email: user.email,
                            isAdmin: false,
                            lastCourses: lastCourses,
                            lastPendingCourse: lastPendingCourse
                        });
                    }
                });
            });
        });
    });
});});


// Protected routes using ensureAuthenticated middleware

newapp2.get('/assignment.html', ensureAuthenticated, (req, res) => {
    const user = req.user;
    res.render('assignment', {
        firstname: user.firstName,
        lastname: user.lastName,
        email: user.email
    });
});

newapp2.get('/student.html', ensureAuthenticated, (req, res) => {
    const user = req.user;
    res.render('student', {
        firstname: user.firstName,
        lastname: user.lastName,
        email: user.email
    });
});

newapp2.get('/grade.html', ensureAuthenticated, (req, res) => {
    const user = req.user;
    res.render('grade', {
        firstname: user.firstName,
        lastname: user.lastName,
        email: user.email
    });
});

newapp2.get('/my-course.html', ensureAuthenticated, (req, res) => {
    const user = req.user;
    const sql = `
    SELECT *
    FROM courses 
  `;
  connection.query(sql, (err, results) => {
    if (err) {
      console.error('Error fetching students:', err);
      return res.status(500).send('Server error');
    }
    res.render('my-course', {
        firstname: user.firstName,
        lastname: user.lastName,
        email: user.email,
        course: results  // pass the full student list
      });
    });
})

//routes to take courses
// Route for specific course details (e.g., GET /course/1)
// Route: GET /course/:id - Fetch and render specific course details
newapp2.get('/course/:id', ensureAuthenticated, (req, res) => {
  const user = req.user;  // Extract user from req (set by ensureAuthenticated)
  console.log('User  object in route:', user);  // TEMP: Verify user is defined (remove after testing)

  if (!user) {
    console.error('No user found in req.user - check authentication');
    return res.status(401).send('Unauthorized - User not authenticated');
  }

  const courseId = parseInt(req.params.id);  // Ensure it's an integer

  if (isNaN(courseId)) {
    return res.status(400).send('Invalid course ID');
  }

  // Step 1: Fetch the specific course from 'courses' table
  const courseQuery = `
    SELECT id, title, description, image, video, audio, file, teacher_id, teacher_full_name, created_at
    FROM courses 
    WHERE id = ?
  `;
  connection.query(courseQuery, [courseId], (err, courseResults) => {
    if (err) {
      console.error('Error fetching course:', err.message);
      return res.status(500).send('Server error fetching course');
    }
    if (courseResults.length === 0) {
      return res.status(404).send('Course not found');
    }
    let course = courseResults[0];  // Single course object

    // Step 2: If teacher_full_name is NULL, fetch from 'signin' table (only for role='admin')
    if (!course.teacher_full_name && course.teacher_id) {
      const teacherQuery = `
        SELECT CONCAT(firstName, ' ', COALESCE(middleName, ''), ' ', lastName) AS teacher_full_name
        FROM signin 
        WHERE id = ? AND role = 'admin'
      `;
      connection.query(teacherQuery, [course.teacher_id], (err, teacherResults) => {
        if (err) {
          console.error('Error fetching teacher:', err.message);
          // Continue without teacher name; don't fail the request
        } else if (teacherResults.length > 0) {
          course.teacher_full_name = teacherResults[0].teacher_full_name;
        }
        // Proceed to fetch assignments - PASS USER EXPLICITLY
        fetchAssignmentsAndRender(course, user, courseId, res);
      });
    } else {
      // teacher_full_name is already set; proceed - PASS USER EXPLICITLY
      fetchAssignmentsAndRender(course, user, courseId, res);
    }
  });
});

// Helper: Fetch assignments and prepare data (accepts user explicitly)
function fetchAssignmentsAndRender(course, user, courseId, res) {
  console.log('In fetchAssignmentsAndRender - User:', user ? 'Defined' : 'Undefined');  // TEMP: Debug

  // Step 3: Fetch assignments for this course (no 'status' column in schema)
  const assignmentsQuery = `
    SELECT id, course_id, title, description, due_date, created_at
    FROM assignments
    WHERE course_id = ?
    ORDER BY due_date ASC
  `;
  connection.query(assignmentsQuery, [courseId], (err, assignmentsResults) => {
    let assignments = [];  // Default empty
    let progress = 0;  // Default

    if (err) {
      console.error('Error fetching assignments:', err.message);
      // Don't crash; use defaults and render
    } else {
      assignments = assignmentsResults || [];  // Ensure array

      // Step 4: Format due_date + Default status to 'pending'
      try {
        assignments = assignments.map(assignment => {
          assignment.status = 'pending';  // Default since no column

          if (assignment.due_date) {
            const dueDate = new Date(assignment.due_date);
            if (!isNaN(dueDate.getTime())) {
              assignment.due_date = dueDate.toISOString().slice(0, 10);
            } else {
              assignment.due_date = 'Invalid Date';
            }
          }
          return assignment;
        });
      } catch (mapErr) {
        console.error('Error formatting assignments:', mapErr.message);
        assignments.forEach(assignment => { assignment.status = 'pending'; });
      }

      // Step 5: Progress defaults to 0 (add user_courses table for real tracking)
      // TODO: Query user_courses if table exists
    }

    // Step 6: Render - PASS USER EXPLICITLY
    renderCoursePage(course, assignments, progress, res, user);
  });
}

// Helper: Render the EJS template (accepts user explicitly)
function renderCoursePage(course, assignments, progress, res, user) {
  console.log('In renderCoursePage - User:', user ? 'Defined' : 'Undefined');  // TEMP: Debug

  res.render('take-course', {
    firstname: user.firstName || '',
    lastname: user.lastName || '',
    email: user.email || '',
    course: course,
    assignments: assignments,
    progress: progress
  });
}

// Streaming Routes for Media BLOBs (Serve video/audio/pdf dynamically)
// Video Stream Route
// Video Stream Route (Path-Based: Fetch path from DB, serve file from disk)
newapp2.get('/course/:id/video', ensureAuthenticatedMedia, (req, res) => {  // CHANGED: Use ensureAuthenticatedMedia
    const courseId = parseInt(req.params.id);
    if (isNaN(courseId) || courseId <= 0) {
        console.error('Invalid course ID:', req.params.id);
        return res.status(400).json({ error: 'Invalid course ID' });
    }

    console.log('Fetching video path for course ID:', courseId);

    const query = `SELECT video FROM courses WHERE id = ?`;
    connection.query(query, [courseId], (err, results) => {
        if (err) {
            console.error('SQL Error:', err);
            return res.status(500).json({ error: 'Server error' });
        }

        if (results.length === 0) {
            console.error('Course not found:', courseId);
            return res.status(404).json({ error: 'Course not found' });
        }

        const videoPath = results[0].video;  // String path from DB (e.g., 'uploads/video.mp4')
        if (!videoPath || typeof videoPath !== 'string' || videoPath.trim() === '' || !videoPath.startsWith('uploads/')) {
            console.error('Invalid video path for ID:', courseId, '- Path:', videoPath || 'null');
            return res.status(404).json({ error: 'Video path invalid or missing' });
        }

        const fullPath = path.join(__dirname, videoPath);

        // FIXED: Check file existence BEFORE sendFile to avoid partial responses
        if (!fs.existsSync(fullPath)) {
            console.error('Video file not found on disk:', fullPath);
            return res.status(404).json({ error: 'Video file missing from server' });
        }

        const stats = fs.statSync(fullPath);
        const contentType = mime.lookup(fullPath) || 'video/mp4';  // DYNAMIC: e.g., 'video/webm' for .webm
        console.log('Serving video from path:', videoPath, '- Full path:', fullPath, '- Size:', (stats.size / (1024 * 1024)).toFixed(2), 'MB', '- MIME:', contentType);

        // Headers for proper video playback
        res.set({
            'Content-Type': contentType,
            'Content-Length': stats.size,
            'Content-Disposition': 'inline',
            'Accept-Ranges': 'bytes',
            'Cache-Control': 'public, max-age=86400',
            'Access-Control-Allow-Origin': '*'
        });

        // FIXED: No callback error handling (log instead; response is committed)
        const stream = fs.createReadStream(fullPath);
        stream.on('error', (err) => {
            console.error('Stream error for video:', err.message);
            if (!res.headersSent) {
                res.status(500).json({ error: 'Error streaming video' });
            }
        });
        stream.pipe(res);
    });
});

// UPDATED: Audio Stream Route (similar fixes)
newapp2.get('/course/:id/audio', ensureAuthenticatedMedia, (req, res) => {  // CHANGED: Use ensureAuthenticatedMedia
    const courseId = parseInt(req.params.id);
    if (isNaN(courseId) || courseId <= 0) {
        console.error('Invalid course ID for audio:', req.params.id);
        return res.status(400).json({ error: 'Invalid course ID' });
    }

    console.log('Fetching audio path for course ID:', courseId);

    const query = `SELECT audio FROM courses WHERE id = ?`;
    connection.query(query, [courseId], (err, results) => {
        if (err) {
            console.error('SQL Error for audio:', err);
            return res.status(500).json({ error: 'Server error' });
        }

        if (results.length === 0) {
            console.error('Course not found for audio:', courseId);
            return res.status(404).json({ error: 'Course not found' });
        }

        const audioPath = results[0].audio;
        if (!audioPath || typeof audioPath !== 'string' || audioPath.trim() === '' || !audioPath.startsWith('uploads/')) {
            console.error('Invalid audio path for ID:', courseId, '- Path:', audioPath || 'null');
            return res.status(404).json({ error: 'Audio path invalid or missing' });
        }

        const fullPath = path.join(__dirname, audioPath);

        if (!fs.existsSync(fullPath)) {
            console.error('Audio file not found on disk:', fullPath);
            return res.status(404).json({ error: 'Audio file missing from server' });
        }

        const stats = fs.statSync(fullPath);
        const contentType = mime.lookup(fullPath) || 'audio/mpeg';  // DYNAMIC: e.g., 'audio/wav' for .wav
        console.log('Serving audio from path:', audioPath, '- Size:', (stats.size / 1024).toFixed(2), 'KB', '- MIME:', contentType);

        res.set({
            'Content-Type': contentType,
            'Content-Length': stats.size,
            'Content-Disposition': 'inline',
            'Accept-Ranges': 'bytes',
            'Cache-Control': 'public, max-age=86400',
            'Access-Control-Allow-Origin': '*'
        });

        const stream = fs.createReadStream(fullPath);
        stream.on('error', (err) => {
            console.error('Stream error for audio:', err.message);
            if (!res.headersSent) {
                res.status(500).json({ error: 'Error streaming audio' });
            }
        });
        stream.pipe(res);
    });
});

// UPDATED: PDF/File Stream Route (similar fixes)
newapp2.get('/course/:id/pdf', ensureAuthenticatedMedia, (req, res) => {  // CHANGED: Use ensureAuthenticatedMedia
    const courseId = parseInt(req.params.id);
    if (isNaN(courseId) || courseId <= 0) {
        console.error('Invalid course ID for PDF:', req.params.id);
        return res.status(400).json({ error: 'Invalid course ID' });
    }

    console.log('Fetching PDF path for course ID:', courseId);

    const query = `SELECT file FROM courses WHERE id = ?`;
    connection.query(query, [courseId], (err, results) => {
        if (err) {
            console.error('SQL Error for PDF:', err);
            return res.status(500).json({ error: 'Server error' });
        }

        if (results.length === 0) {
            console.error('Course not found for PDF:', courseId);
            return res.status(404).json({ error: 'Course not found' });
        }

        const pdfPath = results[0].file;
        if (!pdfPath || typeof pdfPath !== 'string' || pdfPath.trim() === '' || !pdfPath.startsWith('uploads/')) {
            console.error('Invalid PDF path for ID:', courseId, '- Path:', pdfPath || 'null');
            return res.status(404).json({ error: 'PDF path invalid or missing' });
        }

        const fullPath = path.join(__dirname, pdfPath);

        if (!fs.existsSync(fullPath)) {
            console.error('PDF file not found on disk:', fullPath);
            return res.status(404).json({ error: 'PDF file missing from server' });
        }

        const stats = fs.statSync(fullPath);
        const contentType = mime.lookup(fullPath) || 'application/pdf';  // DYNAMIC: e.g., 'application/pdf' for .pdf
        console.log('Serving PDF from path:', pdfPath, '- Size:', (stats.size / (1024 * 1024)).toFixed(2), 'MB', '- MIME:', contentType);

        res.set({
            'Content-Type': contentType,
            'Content-Length': stats.size,
            'Content-Disposition': 'inline',
            'Accept-Ranges': 'bytes',
            'Cache-Control': 'public, max-age=86400',
            'Access-Control-Allow-Origin': '*'
        });

        const stream = fs.createReadStream(fullPath);
        stream.on('error', (err) => {
            console.error('Stream error for PDF:', err.message);
            if (!res.headersSent) {
                res.status(500).json({ error: 'Error streaming PDF' });
            }
        });
        stream.pipe(res);
    });
});

// Optional: Course List Route (for /take-course - lists all courses)
newapp2.get('/take-course', ensureAuthenticated, (req, res) => {
  const user = req.user;
  const sql = `
    SELECT id, title, description, image, teacher_full_name, created_at
    FROM courses 
    ORDER BY created_at DESC
  `;
  connection.query(sql, (err, results) => {
    if (err) {
      console.error('Error fetching courses:', err);
      return res.status(500).send('Server error');
    }
    res.render('take-course-list', {  // Separate EJS for course list (e.g., loop over 'courses')
      firstname: user.firstName || '',
      lastname: user.lastName || '',
      email: user.email || '',
      courses: results  // Array of courses for listing
    });
  });
});

newapp2.get('/profile.html', ensureAuthenticated, (req, res) => {
    const user = req.user;
    res.render('profile', {
        firstname: user.firstName,
        lastname: user.lastName,
        email: user.email
    });
});

newapp2.get('/settings.html', ensureAuthenticated, (req, res) => {
    const user = req.user;
    res.render('settings', {
        firstname: user.firstName,
        lastname: user.lastName,
        email: user.email
    });
});



newapp2.get('/admin-dashboard', ensureAuthenticated, (req, res) => {
    const user = req.user;

    const countsQuery = `
        SELECT 
            (SELECT COUNT(*) FROM signin WHERE role = 'student') AS studentCount,
            (SELECT COUNT(*) FROM signin WHERE role = 'Admin') AS adminCount,
            (SELECT COUNT(*) FROM courses) AS courseCount
    `;

    connection.query(countsQuery, (err, countResults) => {
        if (err) {
            console.error('Error fetching counts:', err);
            return res.status(500).send('Database query error.');
        }

        const counts = countResults[0];

        const lastCoursesQuery = `
            SELECT id, title, description, teacher_full_name, created_at
            FROM courses 
            ORDER BY id DESC 
            LIMIT 4
        `;

        connection.query(lastCoursesQuery, (err, lastCourses) => {
            if (err) {
                console.error('Error fetching last courses:', err);
                return res.status(500).send('Database query error.');
            }

            const lastPendingCourseQuery = `
                SELECT id, title, description, teacher_full_name, created_at
                FROM pending_course 
                ORDER BY id DESC 
                LIMIT 1
            `;

            connection.query(lastPendingCourseQuery, (err, lastPendingCourseResults) => {
                if (err) {
                    console.error('Error fetching last pending course:', err);
                    return res.status(500).send('Database query error.');
                }

                const lastPendingCourse = lastPendingCourseResults.length > 0 ? lastPendingCourseResults[0] : null;

                const lastStudentQuery = `
                    SELECT id, firstName, middleName, lastName, email, phone 
                    FROM signin 
                    WHERE role = 'student' 
                    ORDER BY id DESC 
                    LIMIT 1
                `;

                connection.query(lastStudentQuery, (err, lastStudentResults) => {
                    if (err) {
                        console.error('Error fetching last student:', err);
                        return res.status(500).send('Database query error.');
                    }

                    const lastStudent = lastStudentResults.length > 0 ? lastStudentResults[0] : null;

                    res.render('admin', {
                        firstname: user.firstName,
                        lastname: user.lastName,
                        email: user.email,
                        isAdmin: true,
                        studentRowCount: counts.studentCount,
                        staffRowCount: counts.adminCount,
                        course: counts.courseCount,
                        lastCourses: lastCourses,
                        lastPendingCourse: lastPendingCourse,
                        lastStudent: lastStudent
                    });
                });
            });
        });
    });
});



newapp2.get('/admin-student', ensureAuthenticated, (req, res) => {
  const user = req.user;
  const sql = `
  SELECT id, firstName, lastName, email, phone ,createdAt
  FROM signin 
  WHERE role = 'student'
`;
connection.query(sql, (err, results) => {
  if (err) {
    console.error('Error fetching students:', err);
    return res.status(500).send('Server error');
  }
  res.render('admin-student', {
      firstname: user.firstName,
      lastname: user.lastName,
      email: user.email,
      students: results  // pass the full student list
    });
  });
});


newapp2.get('/admin-schedule', ensureAuthenticated, (req, res) => {
  const user = req.user;
  res.render('admin-schedule', {
      firstname: user.firstName,
      lastname: user.lastName,
      email: user.email
  });
});

newapp2.get('/admin-courses', ensureAuthenticated, (req, res) => {
  const user = req.user;
  const sql = `
  SELECT *
  FROM courses 
`;
connection.query(sql, (err, results) => {
  if (err) {
    console.error('Error fetching students:', err);
    return res.status(500).send('Server error');
  }
  res.render('admin-courses', {
      firstname: user.firstName,
      lastname: user.lastName,
      email: user.email,
      course: results  // pass the full student list
    });
  });
});


newapp2.get('/admin-instructors', ensureAuthenticated, (req, res) => {
  const user = req.user;
  const sql = `
  SELECT id, firstName, lastName, email, phone ,createdAt
  FROM signin 
  WHERE role = 'admin'
`;
connection.query(sql, (err, results) => {
  if (err) {
    console.error('Error fetching students:', err);
    return res.status(500).send('Server error');
  }
  res.render('admin-instructors', {
      firstname: user.firstName,
      lastname: user.lastName,
      email: user.email,
      Admin: results  // pass the full student list
    });
  });
});


newapp2.get('/add-schedule', ensureAuthenticated, (req, res) => {
  const user = req.user;
  res.render('add-schedule', {
      firstname: user.firstName,
      lastname: user.lastName,
      email: user.email
  });
});

newapp2.get('/admin-analysics', ensureAuthenticated, (req, res) => {
    const user = req.user;
  
    const countsQuery = `
      SELECT 
        (SELECT COUNT(*) FROM signin WHERE role = 'student') AS studentCount,
        (SELECT COUNT(*) FROM signin WHERE role = 'Admin') AS adminCount,
        (SELECT COUNT(*) FROM courses) AS courseCount
    `;
  
    connection.query(countsQuery, (err, countResults) => {
      if (err) {
        console.error('Error fetching counts:', err);
        return res.status(500).send('Database query error.');
      }
  
      const counts = countResults[0];
  
      const lastStudentQuery = `
        SELECT id, firstName, middleName, lastName, email, phone 
        FROM signin 
        WHERE role = 'student' 
        ORDER BY id DESC 
        LIMIT 1
      `;
  
      connection.query(lastStudentQuery, (err, lastStudentResults) => {
        if (err) {
          console.error('Error fetching last student:', err);
          return res.status(500).send('Database query error.');
        }
  
        const lastStudent = lastStudentResults.length > 0 ? lastStudentResults[0] : null;
  
        const lastCoursesQuery = `
          SELECT id, title, description, teacher_full_name, created_at
          FROM courses 
          ORDER BY id DESC 
          LIMIT 4
        `;
  
        connection.query(lastCoursesQuery, (err, lastCourses) => {
          if (err) {
            console.error('Error fetching last courses:', err);
            return res.status(500).send('Database query error.');
          }
  
          const lastPendingCourseQuery = `
            SELECT id, title, description, teacher_full_name, created_at
            FROM pending_course 
            ORDER BY id DESC 
            LIMIT 1
          `;
  
          connection.query(lastPendingCourseQuery, (err, lastPendingCourseResults) => {
            if (err) {
              console.error('Error fetching last pending course:', err);
              return res.status(500).send('Database query error.');
            }
  
            const lastPendingCourse = lastPendingCourseResults.length > 0 ? lastPendingCourseResults[0] : null;
  
            res.render('admin-analysics', {
              firstname: user.firstName,
              lastname: user.lastName,
              email: user.email,
              studentRowCount: counts.studentCount,
              staffRowCount: counts.adminCount,
              courseCount: counts.courseCount,
              lastStudent: lastStudent,
              lastCourses: lastCourses,
              lastPendingCourse: lastPendingCourse,
              course: counts.courseCount,
            });
          });
        });
      });
    });
  });


newapp2.get('/admin-setting', ensureAuthenticated, (req, res) => {
  const user = req.user;
  res.render('admin-setting', {
      firstname: user.firstName,
      lastname: user.lastName,
      email: user.email
  });
});


newapp2.get('/add-new-courses', ensureAuthenticated, (req, res) => {
  const user = req.user;
  res.render('add-new-courses', {
      firstname: user.firstName,
      lastname: user.lastName,
      email: user.email
  });
});


newapp2.get('/add-new-instruction', ensureAuthenticated, (req, res) => {
  const user = req.user;
  res.render('add-new-instructor', {
      firstname: user.firstName,
      lastname: user.lastName,
      email: user.email
  });
});


newapp2.get('/add-new-student', ensureAuthenticated, (req, res) => {
  const user = req.user;
  res.render('add-new-student', {
      firstname: user.firstName,
      lastname: user.lastName,
      email: user.email
  });
});



newapp2.post('/admin-courses/add', upload.fields([
    { name: 'image', maxCount: 1 },
    { name: 'video', maxCount: 1 },
    { name: 'audio', maxCount: 1 },
    { name: 'file', maxCount: 1 }
  ]), async (req, res) => {
    const { title, description, assignment , assignmentDescription , assignmentTitle} = req.body;
    
  
    if (!title) {
      return res.status(400).send('Title is required.');
    }
  
    const image = req.files['image'] ? 'uploads/' + req.files['image'][0].filename : null;
    const video = req.files['video'] ? 'uploads/' + req.files['video'][0].filename : null;
    const audio = req.files['audio'] ? 'uploads/' + req.files['audio'][0].filename : null;
    const file = req.files['file'] ? 'uploads/' + req.files['file'][0].filename : null;
  
    
    const teacher_id = req.user.id;
    const firstName = req.user.firstName;
    const lastName = req.user.lastName;
    const teacher_full_name = `${firstName} ${lastName}`;
  
    if (!teacher_id) {
      return res.status(401).send('Unauthorized: teacher_id missing');
    }
  
    connection.beginTransaction(async (err) => {
      if (err) {
        console.error('Transaction error:', err);
        return res.status(500).send('Server error');
      }
  
      try {
        // Insert course
        const courseSql = `
          INSERT INTO pending_course (title, description, image, video, audio,file, teacher_id, teacher_full_name)
          VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        `;
        const courseValues = [title, description , image, video, audio ,file , teacher_id, teacher_full_name, ];
  
        const [courseResult] = await new Promise((resolve, reject) => {
          connection.query(courseSql, courseValues, (err, result) => {
            if (err) reject(err) ,console.log(err);
            else resolve([result]);
          });
        });
  
        const courseId = courseResult.insertId;
  
        if (!assignment) {
          // No assignment data, commit and finish
          return connection.commit((err) => {
            if (err) {
              console.error('Commit error:', err);
              return connection.rollback(() => res.status(500).send('Server error'));
            }
            return res.redirect('/admin-courses');
          });
        }
  
        // Parse assignment JSON
        let assignmentData;
        try {
          assignmentData = JSON.parse(assignment);
        } catch (parseErr) {
          throw new Error('Invalid assignment JSON');
        }
  
     // ...
      let { assignmentTitle, assignmentDescription, dueDate, questions } = assignmentData;
      // Fallback if JSON missing (optional)
      assignmentTitle = assignmentTitle || bodyAssignmentTitle;
      assignmentDescription = assignmentDescription || bodyAssignmentDescription;
  
        if (!assignmentTitle || !dueDate || !Array.isArray(questions) || questions.length === 0) {
          throw new Error('Assignment title, due date, and at least one question are required');
        }
  
        // Insert assignment
        const assignmentSql = `
          INSERT INTO pending_assignment (course_id, title, description, due_date)
          VALUES (?, ?, ?, ?)
        `;
        const assignmentValues = [courseId, assignmentTitle, assignmentDescription || null, dueDate];
  
        const [assignmentResult] = await new Promise((resolve, reject) => {
          connection.query(assignmentSql, assignmentValues, (err, result) => {
            if (err) reject(err);
            else resolve([result]);
          });
        });
  
        const assignmentId = assignmentResult.insertId;
  
        // Insert questions
        for (const q of questions) {
          const { text, optionA, optionB, optionC, optionD, correct } = q;
          if (!text || !optionA || !optionB || !optionC || !optionD || !['A','B','C','D'].includes(correct)) {
            throw new Error('Invalid question data');
          }
  
          const questionSql = `
            INSERT INTO pending_objective_questions
            (assignment_id, question_text, option_a, option_b, option_c, option_d, correct_option)
            VALUES (?, ?, ?, ?, ?, ?, ?)
          `;
          const questionValues = [assignmentId, text, optionA, optionB, optionC, optionD, correct];
  
          await new Promise((resolve, reject) => {
            connection.query(questionSql, questionValues, (err) => {
              if (err) reject(err);
              else resolve();
            });
          });
        }
  
        connection.commit((err) => {
          if (err) {
            console.error('Commit error:', err);
            return connection.rollback(() => res.status(500).send('Server error'));
          }
          res.redirect('/admin-courses');
        });
  
      } catch (error) {
        console.error('Error:', error.message);
        
        connection.rollback(() => {
          res.status(400).send(error.message);
        });
      }
    });
  });

newapp2.get('/edit-course', ensureAuthenticated, (req, res) => {
    const user = req.user;
    const courseId = req.query.id;
   connection.query("SELECT * FROM courses WHERE id = ?", [courseId], (err, card) => {
               if (err) {
                   console.error(err.message);
                   return res.status(500).send('Database query error.');
               } else {
                   if (card.length > 0) {
                       // Render the request-tour page with the property data
                   res.render('edit-courses', {
                       course: card[0],
                       firstname: user.firstName,
                       lastname: user.lastName,
                       email: user.email
                   });
                   
               }
            }
   })
});

//routes for editing pendind courses
newapp2.get('/edit-pending-course', ensureAuthenticated, (req, res) => {
    const user = req.user;
    const courseId = req.query.id;
   connection.query("SELECT * FROM pending_course WHERE id = ?", [courseId], (err, card) => {
               if (err) {
                   console.error(err.message);
                   return res.status(500).send('Database query error.');
               } else {
                   if (card.length > 0) {
                       // Render the request-tour page with the property data
                   res.render('edit-courses', {
                       course: card[0],
                       firstname: user.firstName,
                       lastname: user.lastName,
                       email: user.email
                   });
                   
               }
            }
   })
})

//routes for pending courses
newapp2.get('/pending-courses', ensureAuthenticated, (req, res) => {

    const user = req.user;
    const sql = `
    SELECT *
    FROM pending_course 
  `;
  connection.query(sql, (err, results) => {
    if (err) {
      console.error('Error fetching students:', err);
      return res.status(500).send('Server error');
    }
    res.render('pending-courses', {
        firstname: user.firstName,
        lastname: user.lastName,
        email: user.email,
        course: results  // pass the full student list
      });
    });
  });

// Approve course and its assignment route
// Approve course and its assignment route
newapp2.get('/approve-course', (req, res) => {
  const courseId = req.query.id; // Get the pending course ID from query

  // Check if the ID is provided
  if (!courseId) {
    return res.status(400).send('Course ID is required.');
  }

  connection.beginTransaction((err) => {
    if (err) {
      console.error('Transaction start error:', err.message);
      return res.status(500).send('Server error starting transaction.');
    }

    // Helper: Final cleanup - delete pending course and commit (no assignment dependency)
    function deletePendingCourseAndCommit() {
      const deletePendingCourseSql = "DELETE FROM pending_course WHERE id = ?";
      connection.query(deletePendingCourseSql, [courseId], (err) => {
        if (err) {
          console.error('Delete pending course error:', err.message);
          return connection.rollback(() => {
            res.status(500).send('Error deleting pending course.');
          });
        }
        console.log('Deleted pending course:', courseId);

        // Commit transaction
        connection.commit((err) => {
          if (err) {
            console.error('Commit error:', err.message);
            return connection.rollback(() => {
              res.status(500).send('Server error during commit.');
            });
          }
          console.log('Approval transaction committed successfully');
          res.redirect('/pending-courses');
        });
      });
    }

    try {
      // Step 1: Fetch the pending course
      connection.query(
        "SELECT * FROM pending_course WHERE id = ?",
        [courseId],
        (err, courseResults) => {
          if (err) {
            console.error('Fetch pending course error:', err.message);
            return connection.rollback(() => {
              res.status(500).send('Database query error fetching course.');
            });
          }

          // Check if any course was found
          if (courseResults.length === 0) {
            return connection.rollback(() => {
              res.status(404).send('No course found with that ID.');
            });
          }

          const pendingCourse = courseResults[0];
          console.log('Fetched pending course:', pendingCourse.id);

          // Step 2: Insert the course into the approved courses table
          const courseInsertSql = `
            INSERT INTO courses 
            (title, description, image, video, audio, file, teacher_id, teacher_full_name) 
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
          `;
          connection.query(
            courseInsertSql,
            [
              pendingCourse.title,
              pendingCourse.description,
              pendingCourse.image,
              pendingCourse.video,
              pendingCourse.audio,
              pendingCourse.file,
              pendingCourse.teacher_id,
              pendingCourse.teacher_full_name
            ],
            (err, courseInsertResult) => {
              if (err) {
                console.error('Insert approved course error:', err.message);
                return connection.rollback(() => {
                  res.status(500).send('Error inserting course.');
                });
              }

              const newCourseId = courseInsertResult.insertId;
              console.log('Approved course inserted with ID:', newCourseId);

              // Step 3: Check for and approve assignment (if exists)
              connection.query(
                "SELECT * FROM pending_assignment WHERE course_id = ?",
                [courseId], // Original pending course ID
                (err, assignmentResults) => {
                  if (err) {
                    console.error('Fetch pending assignment error:', err.message);
                    return connection.rollback(() => {
                      res.status(500).send('Database query error fetching assignment.');
                    });
                  }

                  if (assignmentResults.length === 0) {
                    console.log('No pending assignment found for course:', courseId);
                    // No assignment: Proceed to delete pending course and commit
                    return deletePendingCourseAndCommit();
                  }

                  const pendingAssignment = assignmentResults[0];
                  console.log('Fetched pending assignment:', pendingAssignment.id);

                  // Helper for this scope: Cleanup pending assignment and questions, then course
                  // (Defined here to ensure pendingAssignment is in scope, but we pass ID for safety)
                  function cleanupPendingAssignmentAndCourse(newAssignmentId, pendingAssignmentId) {
                    console.log('Starting cleanup for pending assignment ID:', pendingAssignmentId);

                    // Delete pending questions (if any existed)
                    connection.query(
                      "DELETE FROM pending_objective_questions WHERE assignment_id = ?",
                      [pendingAssignmentId],
                      (err) => {
                        if (err) {
                          console.error('Delete pending questions error:', err.message);
                          return connection.rollback(() => {
                            res.status(500).send('Error deleting pending questions.');
                          });
                        }
                        console.log('Deleted pending questions for assignment:', pendingAssignmentId);

                        // Delete pending assignment
                        connection.query(
                          "DELETE FROM pending_assignment WHERE id = ?",
                          [pendingAssignmentId],
                          (err) => {
                            if (err) {
                              console.error('Delete pending assignment error:', err.message);
                              return connection.rollback(() => {
                                res.status(500).send('Error deleting pending assignment.');
                              });
                            }
                            console.log('Deleted pending assignment:', pendingAssignmentId);

                            // Now delete pending course
                            deletePendingCourseAndCommit();
                          }
                        );
                      }
                    );
                  }

                  // Step 3a: Insert assignment into approved assignments table
                  const assignmentInsertSql = `
                    INSERT INTO assignments 
                    (course_id, title, description, due_date) 
                    VALUES (?, ?, ?, ?)
                  `;
                  connection.query(
                    assignmentInsertSql,
                    [
                      newCourseId, // Use the new approved course ID
                      pendingAssignment.title,
                      pendingAssignment.description,
                      pendingAssignment.due_date
                    ],
                    (err, assignmentInsertResult) => {
                      if (err) {
                        console.error('Insert approved assignment error:', err.message);
                        return connection.rollback(() => {
                          res.status(500).send('Error inserting assignment.');
                        });
                      }

                      const newAssignmentId = assignmentInsertResult.insertId;
                      console.log('Approved assignment inserted with ID:', newAssignmentId);

                      // Step 3b: Fetch and approve questions (if any)
                      connection.query(
                        "SELECT * FROM pending_objective_questions WHERE assignment_id = ?",
                        [pendingAssignment.id], // Original pending assignment ID
                        (err, questionsResults) => {
                          if (err) {
                            console.error('Fetch pending questions error:', err.message);
                            return connection.rollback(() => {
                              res.status(500).send('Database query error fetching questions.');
                            });
                          }

                          if (questionsResults.length === 0) {
                            console.log('No pending questions found for assignment:', pendingAssignment.id);
                            // No questions: Proceed to cleanup
                            return cleanupPendingAssignmentAndCourse(newAssignmentId, pendingAssignment.id);
                          }

                          console.log(`Found ${questionsResults.length} pending questions`);

                          // Step 3c: Insert each question into approved objective_questions table
                          let questionInsertsCompleted = 0;
                          questionsResults.forEach((pendingQuestion) => {
                            const questionInsertSql = `
                              INSERT INTO objective_questions 
                              (assignment_id, question_text, option_a, option_b, option_c, option_d, correct_option) 
                              VALUES (?, ?, ?, ?, ?, ?, ?)
                            `;
                            connection.query(
                              questionInsertSql,
                              [
                                newAssignmentId, // Use the new approved assignment ID
                                pendingQuestion.question_text,
                                pendingQuestion.option_a,
                                pendingQuestion.option_b,
                                pendingQuestion.option_c,
                                pendingQuestion.option_d,
                                pendingQuestion.correct_option
                              ],
                              (err) => {
                                if (err) {
                                  console.error('Insert approved question error:', err.message);
                                  return connection.rollback(() => {
                                    res.status(500).send('Error inserting question.');
                                  });
                                }

                                questionInsertsCompleted++;
                                console.log('Approved question inserted for pending ID:', pendingQuestion.id);

                                // If all questions inserted, proceed to cleanup
                                if (questionInsertsCompleted === questionsResults.length) {
                                  cleanupPendingAssignmentAndCourse(newAssignmentId, pendingAssignment.id);
                                }
                              }
                            );
                          });
                        }
                      );
                    }
                  );
                }
              );
            }
          );
        }
      );
    } catch (error) {
      console.error('Unexpected error in approval:', error.message);
      connection.rollback(() => {
        res.status(500).send('Server error.');
      });
    }
  });
});


    //delete-course route
newapp2.get('/delete-course', (req, res) => {
    const courseId =  req.query.id; // Get the ID from the request body
    
    // Check if the ID is provided
    if (!courseId) {
        return res.status(400).send('Property ID is required.');
    }

    // Query the database for the specific courses
    connection.query("SELECT * FROM courses WHERE id = ?", [courseId], (err, results) => {
        if (err) {
            console.error(err.message);
            return res.status(500).send('Database query error.');
        }

        // Check if any course was found
        if (results.length > 0) {
            const course = results[0];
            
                // Now delete the course from the courses table
                const sqlDelete = `DELETE FROM courses WHERE id = ?`;
                connection.query(sqlDelete, [courseId], (err, deleteResults) => {
                    if (err) {
                        console.error(err.message);
                        return res.status(500).send('Error deleting from course table.');
                    }

                    res.redirect('/admin-courses');
                });
        }
        
    });
});



 //delete-course route
 newapp2.get('/delete-pending-course', (req, res) => {
    const courseId =  req.query.id; // Get the ID from the request body
    
    // Check if the ID is provided
    if (!courseId) {
        return res.status(400).send('Property ID is required.');
    }

    // Query the database for the specific courses
    connection.query("SELECT * FROM pending_course WHERE id = ?", [courseId], (err, results) => {
        if (err) {
            console.error(err.message);
            return res.status(500).send('Database query error.');
        }

        // Check if any course was found
        if (results.length > 0) {
            const course = results[0];
            
                // Now delete the course from the pending_course table
                const sqlDelete = `DELETE FROM pending_course WHERE id = ?`;
                connection.query(sqlDelete, [courseId], (err, deleteResults) => {
                    if (err) {
                        console.error(err.message);
                        return res.status(500).send('Error deleting from course table.');
                    }

                    res.redirect('/pending-courses');
                    
                });
        }
        
    });
});


//routes for editing instructors
newapp2.get('/edit-instructor', ensureAuthenticated, (req, res) => {
    const user = req.user;
    const instructorId = req.query.id;
   connection.query("SELECT * FROM signin WHERE id = ?", [instructorId], (err, card) => {
               if (err) {
                   console.error(err.message);
                   return res.status(500).send('Database query error.');
               } else {
                   if (card.length > 0) {
                       // Render the request-tour page with the property data
                   res.render('edit-instructor-details', {
                    instructor: card[0],
                    firstname: user.firstName,
                    lastname: user.lastName,
                    email: user.email
                   });
                   
               }
            }
   });
});



//delete-instrcuctor route
newapp2.get('/delete-instructor', (req, res) => {
    const instructorId =  req.query.id; // Get the ID from the request body
    
    // Check if the ID is provided
    if (!instructorId) {
        return res.status(400).send('Property ID is required.');
    }

    // Query the database for the specific courses
    connection.query("SELECT * FROM signin WHERE id = ?", [instructorId], (err, results) => {
        if (err) {
            console.error(err.message);
            return res.status(500).send('Database query error.');
        }

        // Check if any course was found
        if (results.length > 0) {
            const course = results[0];
            
                // Now delete the course from the pending_course table
                const sqlDelete = `DELETE FROM signin WHERE id = ?`;
                connection.query(sqlDelete, [instructorId], (err, deleteResults) => {
                    if (err) {
                        console.error(err.message);
                        return res.status(500).send('Error deleting from course table.');
                    }

                    res.redirect('/admin-instructors');
                });
        }
        
    });
});





// Update instructor route
newapp2.post('/admin-instructor/update/:id', (req, res) => {
    const instructorId = req.params.id;
  const { firstName, middleName, lastName, email, phone, role } = req.body;

  // Basic validation (you can expand this)
  if (!firstName || !lastName || !email || !phone  || !middleName) {
    return res.status(400).send('Please fill in all required fields.');
  }

  // SQL query to update instructor
  const sql = `
    UPDATE signin
    SET firstName = ?, middleName = ?, lastName = ?, email = ?, phone = ?, role = ?
    WHERE id = ?
  `;

  const values = [firstName, middleName || null, lastName, email, phone, role || 'Instructor', instructorId];

  connection.query(sql, values, (err, result) => {
    if (err) {
      console.error('Error updating instructor:', err);
      return res.status(500).send('Server error');
    }

    if (result.affectedRows === 0) {
      return res.status(404).send('Instructor not found');
    }

    // Redirect or send success message
    res.redirect('/admin-instructors'); // Redirect to instructors list page
    // Or: res.send('Instructor updated successfully!');
  });
});


newapp2.post('/update-course/:id', (req, res) => {
    const { title, description,  video, audio, file } = req.body;
    const courseId = req.params.id;
  
    if (!title || !description) {
      return res.status(400).send('Please fill in all required fields.');
    }
  
    const sql = `
  UPDATE courses
  SET title = ?, description = ?,  video = ?, audio = ?, file = ?
  WHERE id = ?
`;

const values = [title, description,  video, audio, file, courseId];

connection.query(sql, values, (err, result) => {
  if (err) {
    console.error('Error updating course:', err);
    return res.status(500).send('Server error');
  }

  if (result.affectedRows === 0) {
    return res.status(404).send('Course not found');
  }

  res.redirect('/admin-courses');
});
});


newapp2.get('/logout', (req, res) => {
    req.logout(err => {
      if (err) {
        return next(err);
      }
      req.session.destroy(() => {
        res.clearCookie('connect.sid');
        res.redirect('/login');
      });
    });
  });
  
// Start the server
newapp2.listen(9000, () => {
    newapp2.timeout = 0;
    console.log('mcbaysel Server is running at port 9000');
});


