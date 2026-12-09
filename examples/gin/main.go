package main

import (
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	ssotauth "github.com/ptipd-uinsuska-riau/go-ssot-auth"
)

func main() {
	// Initialize SSOT Auth
	ssotConfig := ssotauth.Config{
		BaseURL:   "https://be-sdm.uin-suska.ac.id",
		SecretKey: "your-secret-key-here",
		AppID:     "YOUR-APP-ID",
		Timeout:   30 * time.Second,

		// Konfigurasi yang dianjurkan (v1.2.0)
		VerifyMode:         ssotauth.VerifyRemote,
		ValidateCacheTTL:   time.Minute,
		PermissionCacheTTL: 5 * time.Minute,
		AllowedAudiences:   []string{"YOUR-APP-ID"},
	}

	ssotAuth := ssotauth.New(ssotConfig)

	// Setup Gin router
	r := gin.Default()

	// Public routes (no authentication required)
	r.GET("/", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{
			"message": "Welcome to SSOT Auth Example",
			"version": "1.0.0",
		})
	})

	r.GET("/health", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{
			"status": "healthy",
		})
	})

	// Protected routes (authentication required)
	api := r.Group("/api/v1")
	api.Use(ssotAuth.AuthMiddleware()) // Apply auth middleware to all routes in this group
	{
		// Simple authenticated endpoint
		api.GET("/profile", getProfileHandler)

		// Endpoint with permission check
		api.GET("/users", ssotAuth.RequirePermission("user-read"), getUsersHandler)

		// Endpoint with multiple permissions (user needs ANY of these)
		api.POST("/users", ssotAuth.RequireAnyPermission("user-create", "admin-full"), createUserHandler)

		// Endpoint with role check
		api.DELETE("/users/:id", ssotAuth.RequireRole("admin"), deleteUserHandler)

		// Admin routes
		admin := api.Group("/admin")
		admin.Use(ssotAuth.RequireRole("admin")) // All admin routes require admin role
		{
			admin.GET("/dashboard", getAdminDashboardHandler)
			admin.GET("/settings", getAdminSettingsHandler)
		}
	}

	// Start server
	r.Run(":8080")
}

// getProfileHandler returns the authenticated user's profile
func getProfileHandler(c *gin.Context) {
	// Get user info from context (set by auth middleware)
	userID, _ := ssotauth.GetUserID(c)
	userNIP, _ := ssotauth.GetUserNIP(c)
	userEmail, _ := ssotauth.GetUserEmail(c)
	unitID, _ := ssotauth.GetUserUnitID(c)
	sessionID, _ := ssotauth.GetSessionID(c)

	c.JSON(http.StatusOK, gin.H{
		"status":  1,
		"message": "Profile retrieved successfully",
		"data": gin.H{
			"user_id":    userID,
			"user_nip":   userNIP,
			"user_email": userEmail,
			"unit_id":    unitID,
			"session_id": sessionID,
		},
	})
}

// getUsersHandler returns list of users (requires user-read permission)
func getUsersHandler(c *gin.Context) {
	userID, _ := ssotauth.GetUserID(c)

	c.JSON(http.StatusOK, gin.H{
		"status":  1,
		"message": "Users retrieved successfully",
		"data": []gin.H{
			{"id": "1", "name": "User 1"},
			{"id": "2", "name": "User 2"},
		},
		"requested_by": userID,
	})
}

// createUserHandler creates a new user (requires user-create or admin-full permission)
func createUserHandler(c *gin.Context) {
	userID, _ := ssotauth.GetUserID(c)

	c.JSON(http.StatusCreated, gin.H{
		"status":  1,
		"message": "User created successfully",
		"data": gin.H{
			"id":   "3",
			"name": "New User",
		},
		"created_by": userID,
	})
}

// deleteUserHandler deletes a user (requires admin role)
func deleteUserHandler(c *gin.Context) {
	userID, _ := ssotauth.GetUserID(c)
	targetUserID := c.Param("id")

	c.JSON(http.StatusOK, gin.H{
		"status":  1,
		"message": "User deleted successfully",
		"data": gin.H{
			"deleted_user_id": targetUserID,
		},
		"deleted_by": userID,
	})
}

// getAdminDashboardHandler returns admin dashboard (requires admin role)
func getAdminDashboardHandler(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{
		"status":  1,
		"message": "Admin dashboard data",
		"data": gin.H{
			"total_users":       100,
			"active_users":      85,
			"pending_approvals": 5,
		},
	})
}

// getAdminSettingsHandler returns admin settings (requires admin role)
func getAdminSettingsHandler(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{
		"status":  1,
		"message": "Admin settings",
		"data": gin.H{
			"app_name": "SSOT Auth Example",
			"version":  "1.0.0",
		},
	})
}
