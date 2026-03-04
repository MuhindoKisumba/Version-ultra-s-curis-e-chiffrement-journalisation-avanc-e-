/******************************************************************************************
    VERSION ULTRA SECURISEE
    GESTION PRESENCE PAR CARTE - SQL SERVER
******************************************************************************************/

/******************************************************************************************
1 CREATION BASE + TDE
******************************************************************************************/
CREATE DATABASE GestionPresenceSecure;
GO

USE master;
GO

-- MASTER KEY
CREATE MASTER KEY ENCRYPTION BY PASSWORD = 'Str0ngMasterKey!2026#Secure';
GO

-- CERTIFICAT TDE
CREATE CERTIFICATE Cert_TDE_Presence
WITH SUBJECT = 'Certificat TDE Presence';
GO

-- ACTIVER TDE
USE GestionPresenceSecure;
GO

CREATE DATABASE ENCRYPTION KEY
WITH ALGORITHM = AES_256
ENCRYPTION BY SERVER CERTIFICATE Cert_TDE_Presence;
GO

ALTER DATABASE GestionPresenceSecure
SET ENCRYPTION ON;
GO

/******************************************************************************************
2 TABLES SECURISEES
******************************************************************************************/

CREATE TABLE Departements (
    IdDepartement INT IDENTITY PRIMARY KEY,
    NomDepartement NVARCHAR(100) UNIQUE NOT NULL
);

CREATE TABLE Employes (
    IdEmploye INT IDENTITY PRIMARY KEY,
    Matricule NVARCHAR(50) UNIQUE NOT NULL,
    Nom VARBINARY(256) NOT NULL,      -- CHIFFRE
    Prenom VARBINARY(256) NOT NULL,   -- CHIFFRE
    Email VARBINARY(256),
    IdDepartement INT,
    Statut NVARCHAR(20) DEFAULT 'ACTIF',
    DateCreation DATETIME DEFAULT GETDATE(),
    FOREIGN KEY (IdDepartement) REFERENCES Departements(IdDepartement)
);

CREATE TABLE Cartes (
    IdCarte INT IDENTITY PRIMARY KEY,
    NumeroCarte NVARCHAR(100) UNIQUE NOT NULL,
    UID_Hash VARBINARY(256) UNIQUE NOT NULL, -- HASH SHA2_512
    IdEmploye INT NOT NULL,
    TentativesInvalides INT DEFAULT 0,
    Statut NVARCHAR(20) DEFAULT 'ACTIVE',
    DateExpiration DATE,
    FOREIGN KEY (IdEmploye) REFERENCES Employes(IdEmploye)
);

CREATE TABLE Terminaux (
    IdTerminal INT IDENTITY PRIMARY KEY,
    NomTerminal NVARCHAR(100),
    AdresseIP NVARCHAR(50),
    CleAPI VARBINARY(256), -- CHIFFRE
    Actif BIT DEFAULT 1
);

CREATE TABLE Presences (
    IdPresence INT IDENTITY PRIMARY KEY,
    IdEmploye INT,
    IdCarte INT,
    IdTerminal INT,
    DateHeurePassage DATETIME DEFAULT GETDATE(),
    TypePassage NVARCHAR(20),
    HostName NVARCHAR(150) DEFAULT HOST_NAME(),
    AppName NVARCHAR(150) DEFAULT APP_NAME(),
    IpClient NVARCHAR(50) DEFAULT CONNECTIONPROPERTY('client_net_address'),
    FOREIGN KEY (IdEmploye) REFERENCES Employes(IdEmploye),
    FOREIGN KEY (IdCarte) REFERENCES Cartes(IdCarte),
    FOREIGN KEY (IdTerminal) REFERENCES Terminaux(IdTerminal)
);

CREATE TABLE JournalSecurite (
    IdLog INT IDENTITY PRIMARY KEY,
    Evenement NVARCHAR(255),
    Details NVARCHAR(MAX),
    DateLog DATETIME DEFAULT GETDATE(),
    Utilisateur NVARCHAR(150) DEFAULT SYSTEM_USER,
    IpClient NVARCHAR(50) DEFAULT CONNECTIONPROPERTY('client_net_address')
);

/******************************************************************************************
3 TRIGGER SECURITE CARTE
******************************************************************************************/
GO
CREATE TRIGGER TR_VerificationCarte
ON Presences
INSTEAD OF INSERT
AS
BEGIN
    DECLARE @IdCarte INT;

    SELECT @IdCarte = IdCarte FROM inserted;

    IF EXISTS (
        SELECT 1 FROM Cartes
        WHERE IdCarte = @IdCarte
        AND (Statut <> 'ACTIVE'
             OR DateExpiration < GETDATE()
             OR TentativesInvalides >= 5)
    )
    BEGIN
        INSERT INTO JournalSecurite(Evenement,Details)
        VALUES('ACCES REFUSE','Carte bloquee ou expiree');
        RAISERROR('ACCES REFUSE - CARTE BLOQUEE',16,1);
        RETURN;
    END

    INSERT INTO Presences(IdEmploye,IdCarte,IdTerminal,TypePassage)
    SELECT IdEmploye,IdCarte,IdTerminal,TypePassage FROM inserted;
END;
GO

/******************************************************************************************
4 PROCEDURE SECURISEE AVEC HASH
******************************************************************************************/
GO
CREATE PROCEDURE EnregistrerPassageSecure
    @UID NVARCHAR(200),
    @IdTerminal INT,
    @TypePassage NVARCHAR(20)
AS
BEGIN
    SET NOCOUNT ON;

    DECLARE @Hash VARBINARY(256);
    DECLARE @IdCarte INT;
    DECLARE @IdEmploye INT;

    SET @Hash = HASHBYTES('SHA2_512', @UID);

    SELECT @IdCarte = IdCarte,
           @IdEmploye = IdEmploye
    FROM Cartes
    WHERE UID_Hash = @Hash;

    IF @IdCarte IS NULL
    BEGIN
        INSERT INTO JournalSecurite(Evenement,Details)
        VALUES('TENTATIVE INVALIDE','UID inconnu');

        RETURN;
    END

    INSERT INTO Presences(IdEmploye,IdCarte,IdTerminal,TypePassage)
    VALUES(@IdEmploye,@IdCarte,@IdTerminal,@TypePassage);
END;
GO

/******************************************************************************************
5 AUDIT SQL SERVER AVANCE
******************************************************************************************/
USE master;
GO

CREATE SERVER AUDIT Audit_Presence
TO FILE (FILEPATH = 'C:\AuditPresence\');
GO

ALTER SERVER AUDIT Audit_Presence WITH (STATE = ON);
GO

CREATE SERVER AUDIT SPECIFICATION Audit_Login_Spec
FOR SERVER AUDIT Audit_Presence
ADD (FAILED_LOGIN_GROUP),
ADD (SUCCESSFUL_LOGIN_GROUP);
GO

ALTER SERVER AUDIT SPECIFICATION Audit_Login_Spec
WITH (STATE = ON);
GO

/******************************************************************************************
6 ROLE SECURISE
******************************************************************************************/
USE GestionPresenceSecure;
GO

CREATE ROLE AdminSecurite;
CREATE ROLE OperateurPointage;

GRANT EXECUTE ON EnregistrerPassageSecure TO OperateurPointage;
GRANT SELECT ON Presences TO AdminSecurite;
GRANT SELECT ON JournalSecurite TO AdminSecurite;

/******************************************************************************************
7 INDEX SECURITE
******************************************************************************************/
CREATE INDEX IDX_UID_HASH ON Cartes(UID_Hash);
CREATE INDEX IDX_DatePresence ON Presences(DateHeurePassage);

/******************************************************************************************
FIN VERSION ULTRA SECURISEE
******************************************************************************************/
