package main

import (
	"log"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	ssotauth "github.com/ptipd-uinsuska-riau/go-ssot-auth"
)

func main() {
	// Initialize SSOT Auth
	ssotConfig := ssotauth.Config{
		BaseURL: "https://be-sdm.uin-suska.ac.id",
		AppID:   "YOUR-APP-ID",
		Timeout: 5 * time.Second,

		// Dianjurkan (v1.3.0): SDM yang menilai token, tanpa SecretKey
		VerifyMode:         ssotauth.VerifySDM,
		ValidateCacheTTL:   time.Minute,
		PermissionCacheTTL: 5 * time.Minute,
		AllowedAudiences:   []string{"YOUR-APP-ID"},
	}

	if err := ssotConfig.Validate(); err != nil {
		log.Fatal(err)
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
		api.GET("/users", ssotAuth.RequirePermission("app.user.read"), getUsersHandler)

		// Endpoint with multiple permissions (user needs ANY of these)
		api.POST("/users", ssotAuth.RequireAnyPermission("app.user.create", "app.admin.full"), createUserHandler)

		// Endpoint requiring all listed permissions
		api.DELETE("/users/:id", ssotAuth.RequireAllPermissions("app.user.read", "app.user.delete"), deleteUserHandler)

		// Admin routes
		admin := api.Group("/admin")
		admin.Use(ssotAuth.RequirePermission("app.admin.full")) // All admin routes require this permission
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
	userEmail, _ := ssotauth.GetUserEmail(c)
	unitID, _ := ssotauth.GetUserUnitID(c)
	sessionID, _ := ssotauth.GetSessionID(c)

	c.JSON(http.StatusOK, gin.H{
		"status":  1,
		"message": "Profile retrieved successfully",
		"data": gin.H{
			"user_id":    userID,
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

// deleteUserHandler deletes a user (requires a permission)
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

// getAdminDashboardHandler returns admin dashboard (requires a permission)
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

// getAdminSettingsHandler returns admin settings (requires a permission)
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
