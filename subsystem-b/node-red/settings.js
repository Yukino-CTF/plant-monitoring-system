const adminUser = process.env.NODE_RED_ADMIN_USER;
const adminHash = process.env.NODE_RED_ADMIN_HASH;
const credentialSecret = process.env.NODE_RED_CREDENTIAL_SECRET;

// Prevent startup if security settings are missing
if (!adminUser || !adminHash || !credentialSecret) {
    throw new Error("Missing Node-RED security configuration");
}

// Validate password hash format
if (!/^\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}$/.test(adminHash)) {
    throw new Error("Invalid administrator password hash");
}

module.exports = {
    uiPort: 1880,

    flowFile: "/opt/pms/flows.json",
    httpNodeAuth: { user: adminUser, pass: adminHash },
    nodesDir: "/opt/pms",

    // Encrypt stored credentials
    credentialSecret: credentialSecret,

    // Protect the editor and administration API
    adminAuth: {
        type: "credentials",
        users: [
            {
                username: adminUser,
                password: adminHash,
                permissions: "*"
            }
        ]
    },

    // Prevent automatic external module installation
    functionExternalModules: false,
    functionGlobalContext: {
        pms: require("/data/pms.js"),
        createAjv: function () {
            const Ajv2020 = require("/opt/pms/node_modules/ajv/dist/2020").default;
            const addFormats = require("/opt/pms/node_modules/ajv-formats");
            const ajv = new Ajv2020({
                strict: true,
                allErrors: true
            });
            addFormats(ajv);
            return ajv;
        }
    },

    // Security and application logging
    logging: {
        console: {
            level: "info",
            metrics: false,
            audit: true
        }
    },

    // Disable Node-RED projects
    editorTheme: {
        projects: {
            enabled: false
        }
    }
};