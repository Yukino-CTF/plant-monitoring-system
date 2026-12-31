'use strict';
// Existing-volume migration. Preserve values, collation and nullability.
// Run only on the PMS MySQL schema from the isolated Mobius service.
const fs = require('fs');
const mysql = require('mysql2/promise');
const cols = [
  {
    "table": "acp_audit",
    "col": "origin",
    "definition": "`origin` varchar(200) DEFAULT NULL"
  },
  {
    "table": "acp_audit",
    "col": "cr",
    "definition": "`cr` varchar(200) CHARACTER SET utf8 COLLATE utf8_bin DEFAULT NULL"
  },
  {
    "table": "cin",
    "col": "cr",
    "definition": "`cr` varchar(200) CHARACTER SET utf8 COLLATE utf8_bin NOT NULL"
  },
  {
    "table": "cnt",
    "col": "cr",
    "definition": "`cr` varchar(200) CHARACTER SET utf8 COLLATE utf8_bin NOT NULL"
  },
  {
    "table": "fcnt",
    "col": "cr",
    "definition": "`cr` varchar(200) COLLATE utf8_bin DEFAULT NULL"
  },
  {
    "table": "grp",
    "col": "cr",
    "definition": "`cr` varchar(200) CHARACTER SET utf8 COLLATE utf8_bin NOT NULL"
  },
  {
    "table": "lcp",
    "col": "cr",
    "definition": "`cr` varchar(200) CHARACTER SET utf8 COLLATE utf8_bin NOT NULL"
  },
  {
    "table": "mgo",
    "col": "cr",
    "definition": "`cr` varchar(200) CHARACTER SET utf8 COLLATE utf8_bin DEFAULT NULL"
  },
  {
    "table": "mms",
    "col": "cr",
    "definition": "`cr` varchar(200) CHARACTER SET utf8 COLLATE utf8_bin DEFAULT NULL"
  },
  {
    "table": "nod",
    "col": "cr",
    "definition": "`cr` varchar(200) CHARACTER SET utf8 COLLATE utf8_bin DEFAULT NULL"
  },
  {
    "table": "smd",
    "col": "cr",
    "definition": "`cr` varchar(200) CHARACTER SET utf8 COLLATE utf8_bin DEFAULT NULL"
  },
  {
    "table": "sub",
    "col": "cr",
    "definition": "`cr` varchar(200) CHARACTER SET utf8 COLLATE utf8_bin DEFAULT NULL"
  }
];
async function main() {
  const conf = JSON.parse(fs.readFileSync('/app/conf.json','utf8'));
  const conn = await mysql.createConnection({host:process.env.MYSQL_HOST || 'mysql',user:process.env.MYSQL_USER || 'pms_app',password:conf.dbpass,database:'mobiusdb',connectTimeout:10000});
  try {
    for (const {table,col,definition} of cols) {
      const [rows] = await conn.execute('SELECT DATA_TYPE, CHARACTER_MAXIMUM_LENGTH FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME=? AND COLUMN_NAME=?',[table,col]);
      if(rows.length!==1 || rows[0].DATA_TYPE!=='varchar') throw Error('Unexpected schema at '+table+'.'+col);
      const length=Number(rows[0].CHARACTER_MAXIMUM_LENGTH);
      if(length===45){
        // Identifiers and definitions come only from fixed, reviewed schema literals.
        await conn.query('ALTER TABLE `'+table+'` MODIFY COLUMN '+definition);
        console.log('ORIGIN_COLUMN_MIGRATED',table+'.'+col);
      } else if(length<200) throw Error('Unexpected origin width at '+table+'.'+col);
      const [after]=await conn.execute('SELECT CHARACTER_MAXIMUM_LENGTH AS n FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME=? AND COLUMN_NAME=?',[table,col]);
      if(Number(after[0]?.n)<200) throw Error('Migration verification failed at '+table+'.'+col);
    }
    console.log('ORIGIN_SCHEMA_READY',cols.length);
  } finally { await conn.end(); }
}
main().catch(e=>{console.error('ORIGIN_SCHEMA_MIGRATION_FAILED',e.code || e.message);process.exitCode=1;});
