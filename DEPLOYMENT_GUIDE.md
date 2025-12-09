# 🚀 Deployment Guide: Publishing go-ssot-auth Library

## 📋 Prerequisites

- [x] Library code completed
- [x] Documentation written
- [x] Examples created
- [x] Git repository initialized
- [ ] GitHub repository created
- [ ] Library tested

---

## 🔧 Step 1: Create GitHub Repository

### Option A: Via GitHub Web Interface

1. Go to https://github.com/ptipd-uinsuska-riau
2. Click "New repository"
3. Repository name: `go-ssot-auth`
4. Description: "Go library for SSOT authentication and authorization"
5. Visibility: **Public** (for go get to work) or **Private** (if internal only)
6. **DO NOT** initialize with README (we already have one)
7. Click "Create repository"

### Option B: Via GitHub CLI

```bash
cd D:/PROJECT/BE/go-ssot-auth
gh repo create ptipd-uinsuska-riau/go-ssot-auth --public --source=. --remote=origin
```

---

## 📤 Step 2: Push to GitHub

```bash
cd D:/PROJECT/BE/go-ssot-auth

# Add remote (if not using GitHub CLI)
git remote add origin https://github.com/ptipd-uinsuska-riau/go-ssot-auth.git

# Push to GitHub
git push -u origin main
```

---

## 🏷️ Step 3: Create Release Tag

```bash
# Create and push tag
git tag v1.0.0
git push origin v1.0.0
```

Or create release via GitHub web interface:
1. Go to repository → Releases
2. Click "Create a new release"
3. Tag: `v1.0.0`
4. Title: `v1.0.0 - Initial Release`
5. Description: Copy from CHANGELOG.md
6. Click "Publish release"

---

## 📦 Step 4: Make Library Available

### For Public Repository:

Library is immediately available via:
```bash
go get github.com/ptipd-uinsuska-riau/go-ssot-auth@v1.0.0
```

### For Private Repository:

Users need to configure Git credentials:

```bash
# Option 1: HTTPS with token
git config --global url."https://${GITHUB_TOKEN}@github.com/".insteadOf "https://github.com/"

# Option 2: SSH
git config --global url."git@github.com:".insteadOf "https://github.com/"

# Then set GOPRIVATE
go env -w GOPRIVATE=github.com/ptipd-uinsuska-riau/*
```

---

## 🧪 Step 5: Test Installation

Create a test project:

```bash
mkdir test-ssot-auth
cd test-ssot-auth
go mod init test-app

# Install library
go get github.com/ptipd-uinsuska-riau/go-ssot-auth@v1.0.0

# Create test file
cat > main.go << 'EOF'
package main

import (
    "fmt"
    ssotauth "github.com/ptipd-uinsuska-riau/go-ssot-auth"
)

func main() {
    config := ssotauth.Config{
        BaseURL:   "https://be-sdm.uin-suska.ac.id",
        SecretKey: "test",
        AppID:     "TEST",
    }
    
    ssotAuth := ssotauth.New(config)
    fmt.Printf("SSOT Auth initialized: %v\n", ssotAuth != nil)
}
EOF

# Run test
go run main.go
```

Expected output:
```
SSOT Auth initialized: true
```

---

## 📝 Step 6: Update Existing Projects

### In remun-dosen-be project:

1. **Add library dependency:**
```bash
cd D:/PROJECT/BE/remun-dosen-be
go get github.com/ptipd-uinsuska-riau/go-ssot-auth@v1.0.0
```

2. **Update boot/boot.go:**
```go
import (
    ssotauth "github.com/ptipd-uinsuska-riau/go-ssot-auth"
)

// Replace custom middleware initialization with library
ssotAuth := ssotauth.New(ssotauth.Config{
    BaseURL:   cfg.SSOT.BaseURL,
    SecretKey: cfg.JWT.SecretKey,
    AppID:     cfg.SSOT.AppID,
    Timeout:   time.Duration(cfg.SSOT.Timeout) * time.Second,
})

// Use library middleware
authMiddleware := ssotAuth.AuthMiddleware()
permMiddleware := ssotAuth
```

3. **Update router/router.go:**
```go
// Use library middleware
adminGroup.Use(permMiddleware.RequirePermission("admin-access"))
```

4. **Remove old middleware files** (optional):
```bash
# Backup first
git mv infrastructure/middleware/auth.go infrastructure/middleware/auth.go.bak
git mv infrastructure/middleware/permission.go infrastructure/middleware/permission.go.bak
```

5. **Test and deploy:**
```bash
go build
./remun-dosen -env=local
```

---

## 🔄 Step 7: Version Management

### Semantic Versioning

- **v1.0.0** - Initial release
- **v1.0.x** - Bug fixes (backward compatible)
- **v1.x.0** - New features (backward compatible)
- **v2.0.0** - Breaking changes

### Creating New Versions

```bash
# Make changes
git add .
git commit -m "feat: add new feature"

# Create new tag
git tag v1.1.0
git push origin v1.1.0

# Update CHANGELOG.md
```

### Users Update to New Version

```bash
go get github.com/ptipd-uinsuska-riau/go-ssot-auth@v1.1.0
go mod tidy
```

---

## 📊 Step 8: Monitoring Usage

### GitHub Insights

Check repository insights for:
- Number of clones
- Number of forks
- Traffic sources
- Popular content

### Go Package Discovery

Submit to:
- https://pkg.go.dev/ (automatic for public repos)
- https://awesome-go.com/ (manual submission)

---

## 🐛 Step 9: Maintenance

### Bug Reports

Users can report bugs via GitHub Issues:
1. Go to repository → Issues
2. Click "New issue"
3. Describe the bug
4. Submit

### Pull Requests

Accept contributions via Pull Requests:
1. Fork repository
2. Create feature branch
3. Make changes
4. Submit PR
5. Review and merge

---

## 📚 Step 10: Documentation Updates

Keep documentation up-to-date:

1. **README.md** - Update for new features
2. **USAGE.md** - Add new examples
3. **CHANGELOG.md** - Document all changes
4. **examples/** - Add new examples

---

## ✅ Deployment Checklist

- [ ] GitHub repository created
- [ ] Code pushed to GitHub
- [ ] Release tag created (v1.0.0)
- [ ] Library tested with `go get`
- [ ] Documentation reviewed
- [ ] Examples tested
- [ ] CHANGELOG.md updated
- [ ] Existing projects updated (optional)
- [ ] Team notified about new library

---

## 🎯 Next Steps

1. **Create GitHub repository**
2. **Push code to GitHub**
3. **Create v1.0.0 release**
4. **Test installation**
5. **Update remun-dosen-be to use library** (optional)
6. **Share with team**

---

## 📞 Support

For deployment issues:
- Check GitHub Actions logs
- Review go.mod and go.sum
- Verify Git credentials
- Contact PTIPD team

---

**Ready to deploy!** 🚀

