export interface StorageCapabilities {
  providerName: 's3_multipart' | 'local_chunked';
  displayLabel: string;
  supportsDirectPresignedParts: boolean;
  supportsResumableMultipart: boolean;
  maxSingleObjectBytes: number;
  effectiveMaxObjectBytes?: number;
  recommendedPartSizeBytes: number;
  maxPartsPerUpload: number;
  isConfiguredFor600GbPlus: boolean;
  availableDiskBytes: number | null;
  configurationNote: string;
}

export interface UserProfile {
  id: string;
  uid: string;
  accountCode: string;
  fullName: string;
  phoneNumber: string | null;
  email: string;
  accountStatus: string;
  preferredLanguage: string;
  timezone: string;
  adminNotes?: string | null;
  createdAt: string;
}

export interface StorageQuota {
  baseStorageBytes: number;
  purchasedStorageBytes: number;
  totalStorageBytes: number;
  usedStorageBytes: number;
  reservedStorageBytes: number;
  availableStorageBytes: number;
}

export interface DriveFolder {
  id: string;
  userId: string;
  parentFolderId: string | null;
  folderName: string;
  folderColor: string;
  isStarred: boolean;
  isVault: boolean;
  isTrashed: boolean;
  createdAt: string;
  updatedAt: string;
}

export interface DriveFile {
  id: string;
  userId: string;
  folderId: string | null;
  originalName: string;
  storageProvider: string;
  storageBucket: string;
  storageKey: string;
  mimeType: string;
  fileExtension: string;
  fileCategory: string;
  fileSizeBytes: number;
  uploadStatus: string;
  scanStatus: string;
  isStarred: boolean;
  isTrashed: boolean;
  isVault: boolean;
  createdAt: string;
  updatedAt: string;
}

export interface SubscriptionPlan {
  id: string;
  slug: string;
  name: string;
  tagline: string;
  description: string;
  storageBytes: number;
  priceBdt: number;
  promoPriceBdt: number | null;
  billingDurationDays: number;
  displayOrder: number;
  status: string;
  isActive: boolean;
  features: string[];
}

export interface PaymentMethod {
  id: string;
  code: string;
  displayName: string;
  receivingNumber: string;
  accountType: string;
  instructions: string;
  isActive: boolean;
  displayOrder: number;
}

export interface SystemAnnouncement {
  id: string;
  title: string;
  body: string;
  noticeType: string;
  targetGroup: string;
  isActive: boolean;
  startsAt: string;
  expiresAt: string | null;
  createdAt: string;
}
